package services

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"
	"strings"
	"unicode/utf8"
)

const chatFileLimit = 10 * 1024 * 1024

var chatPDFBinary = "pdftotext"

type chatBoundedOutput struct {
	bytes.Buffer
	limit int
}

func (w *chatBoundedOutput) Write(p []byte) (int, error) {
	if w.Len()+len(p) > w.limit {
		return 0, errors.New("extracted document exceeds text limit")
	}
	return w.Buffer.Write(p)
}
func extractChatFile(ctx context.Context, name string, raw []byte) (string, []hexChatPage, string, error) {
	empty := []hexChatPage{}
	ext := strings.ToLower(filepath.Ext(name))
	if len(raw) == 0 || len(raw) > chatFileLimit {
		return "", empty, "", errors.New("empty file or file exceeds 10 MB")
	}
	if ext == ".pdf" {
		if !bytes.HasPrefix(raw, []byte("%PDF-")) {
			return "", empty, "", errors.New("invalid PDF signature")
		}
		reply, err := tools.ConversationDocument(ctx, "extract", map[string]string{"name": name, "data": base64.StdEncoding.EncodeToString(raw)})
		if err != nil {
			return "", empty, "", errors.New("PDF extraction unavailable, encrypted, malformed, over budget or timed out")
		}
		var result struct {
			Pages   []hexChatPage `json:"pages"`
			Warning string        `json:"warning"`
		}
		if json.Unmarshal(reply, &result) != nil {
			return "", empty, "", errors.New("invalid PDF extraction response")
		}
		return "application/pdf", result.Pages, result.Warning, nil
	}
	if ext == ".docx" {
		z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil || len(z.File) > 2000 {
			return "", empty, "", errors.New("invalid or excessive DOCX archive")
		}
		for _, f := range z.File {
			if f.Name != "word/document.xml" {
				continue
			}
			if f.UncompressedSize64 > 2*1024*1024 {
				return "", empty, "", errors.New("DOCX expanded text exceeds limit")
			}
			r, err := f.Open()
			if err != nil {
				return "", empty, "", err
			}
			defer r.Close()
			decoder := xml.NewDecoder(io.LimitReader(r, 2*1024*1024+1))
			var text strings.Builder
			inText := false
			for {
				tok, err := decoder.Token()
				if err == io.EOF {
					break
				}
				if err != nil {
					return "", empty, "", errors.New("malformed DOCX XML")
				}
				switch t := tok.(type) {
				case xml.StartElement:
					if t.Name.Local == "t" {
						inText = true
					}
					if t.Name.Local == "tab" {
						text.WriteString("\t")
					}
				case xml.EndElement:
					if t.Name.Local == "t" {
						inText = false
					}
					if t.Name.Local == "p" {
						text.WriteString("\n")
					}
				case xml.CharData:
					if inText {
						text.Write(t)
					}
				}
			}
			return "application/vnd.openxmlformats-officedocument.wordprocessingml.document", []hexChatPage{{1, text.String()}}, "DOCX uses a text section reference; layout page numbers are unavailable.", nil
		}
		return "", empty, "", errors.New("DOCX document.xml is missing")
	}
	if ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".webp" {
		detected := http.DetectContentType(raw)
		if detected != "image/png" && detected != "image/jpeg" && detected != "image/webp" {
			return "", empty, "", errors.New("image signature does not match a supported format")
		}
		width, height := 0, 0
		if detected == "image/webp" {
			if len(raw) >= 30 && string(raw[12:16]) == "VP8X" {
				width = 1 + int(raw[24]) + int(raw[25])<<8 + int(raw[26])<<16
				height = 1 + int(raw[27]) + int(raw[28])<<8 + int(raw[29])<<16
			} else if len(raw) >= 25 && string(raw[12:16]) == "VP8L" && raw[20] == 0x2f {
				bits := binary.LittleEndian.Uint32(raw[21:25])
				width = int(bits&0x3fff) + 1
				height = int((bits>>14)&0x3fff) + 1
			} else if len(raw) >= 30 && string(raw[12:16]) == "VP8 " && bytes.Equal(raw[23:26], []byte{0x9d, 0x01, 0x2a}) {
				width = int(binary.LittleEndian.Uint16(raw[26:28]) & 0x3fff)
				height = int(binary.LittleEndian.Uint16(raw[28:30]) & 0x3fff)
			}
		} else {
			cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
			if err == nil {
				width, height = cfg.Width, cfg.Height
			}
		}
		if width < 1 || height < 1 || width > 8192 || height > 8192 || int64(width)*int64(height) > 16000000 {
			return "", empty, "", errors.New("invalid image or image exceeds 16 megapixels")
		}
		if len(raw) > 4*1024*1024 {
			return "", empty, "", errors.New("image exceeds 4 MB")
		}
		return detected, empty, "Image understanding requires a model with detected vision capability.", nil
	}
	if ext != ".txt" && ext != ".md" && ext != ".markdown" && ext != ".json" && ext != ".csv" {
		return "", empty, "", errors.New("supported files: PDF, TXT, Markdown, JSON, CSV, DOCX, PNG, JPEG and WebP")
	}
	if !utf8.Valid(raw) || bytes.ContainsRune(raw, 0) || len(raw) > 2*1024*1024 {
		return "", empty, "", errors.New("text must be valid UTF-8 without NUL, maximum 2 MB")
	}
	kind := "text/plain"
	if ext == ".json" {
		if !json.Valid(raw) {
			return "", empty, "", errors.New("invalid JSON document")
		}
		kind = "application/json"
	}
	if ext == ".csv" {
		reader := csv.NewReader(bytes.NewReader(raw))
		reader.FieldsPerRecord = -1
		for {
			_, err := reader.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", empty, "", errors.New("invalid CSV document")
			}
		}
		kind = "text/csv"
	}
	if ext == ".md" || ext == ".markdown" {
		kind = "text/markdown"
	}
	return kind, []hexChatPage{{1, string(raw)}}, "Text section reference; original page numbers are unavailable.", nil
}
func (s *HexWorkspaceService) UploadChatFile(c *gin.Context) {
	row, ok := s.chatOwner(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, chatFileLimit+65536)
	if err := c.Request.ParseMultipartForm(1024 * 1024); err != nil {
		c.JSON(400, gin.H{"error": "Invalid upload or file exceeds 10 MB"})
		return
	}
	if c.Request.MultipartForm != nil {
		defer c.Request.MultipartForm.RemoveAll()
	}
	header, err := c.FormFile("file")
	if err != nil {
		c.JSON(400, gin.H{"error": "Select a file"})
		return
	}
	name := filepath.Base(strings.ReplaceAll(header.Filename, "\\", "/"))
	if len(name) > 160 || strings.ContainsAny(name, "\x00\r\n") {
		c.JSON(400, gin.H{"error": "Invalid filename"})
		return
	}
	file, err := header.Open()
	if err != nil {
		c.JSON(400, gin.H{"error": "File unreadable"})
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, chatFileLimit+1))
	if err != nil {
		c.JSON(400, gin.H{"error": "File unreadable"})
		return
	}
	kind, pages, warning, err := extractChatFile(c.Request.Context(), name, raw)
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	id, _ := newHexWorkspaceID()
	sum := sha256.Sum256(raw)
	image := []byte{}
	if strings.HasPrefix(kind, "image/") {
		image = raw
	}
	pageJSON, _ := json.Marshal(pages)
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	var count, total int
	if err = s.db.Raw(`SELECT count(*),coalesce(sum(size),0) FROM hex_chat_files WHERE conversation_id=?`, row.ID).Row().Scan(&count, &total); err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	if count >= 12 || total+len(raw) > 32*1024*1024 {
		c.JSON(400, gin.H{"error": "Conversation upload budget reached (12 files / 32 MB)"})
		return
	}
	if err = s.db.Exec(`INSERT INTO hex_chat_files(id,conversation_id,name,mime,size,sha256,pages,warning,image_data)VALUES(?,?,?,?,?,?,?,?,?)`, id, row.ID, name, kind, len(raw), hex.EncodeToString(sum[:]), string(pageJSON), warning, image).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	response.Success(c, 201, hexChatFile{ID: id, Name: name, MIME: kind, Size: len(raw), SHA256: hex.EncodeToString(sum[:]), Pages: pageJSON, Warning: warning})
}
func (s *HexWorkspaceService) chatFile(c *gin.Context) (hexChatFile, bool) {
	row, ok := s.chatOwner(c)
	if !ok {
		return hexChatFile{}, false
	}
	var f hexChatFile
	if s.db.Raw(`SELECT id,name,mime,size,sha256,pages,warning,image_data FROM hex_chat_files WHERE conversation_id=? AND removed=FALSE AND id=?`, row.ID, c.Param("fileID")).Scan(&f).Error != nil || f.ID == "" {
		response.Error(c, response.ErrHexWorkspaceNotFound, nil)
		return f, false
	}
	return f, true
}
func (s *HexWorkspaceService) GetChatFile(c *gin.Context) {
	f, ok := s.chatFile(c)
	if ok {
		response.Success(c, 200, f)
	}
}
func (s *HexWorkspaceService) DownloadChatFile(c *gin.Context) {
	f, ok := s.chatFile(c)
	if !ok {
		return
	}
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Security-Policy", "default-src 'none'; sandbox")
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.Name}))
	if len(f.ImageData) > 0 {
		c.Data(200, f.MIME, f.ImageData)
		return
	}
	var pages []hexChatPage
	json.Unmarshal(f.Pages, &pages)
	var text strings.Builder
	for _, p := range pages {
		fmt.Fprintf(&text, "Page / section %d\n%s\n\n", p.Page, p.Text)
	}
	c.Data(200, "text/plain; charset=utf-8", []byte(text.String()))
}

func (s *HexWorkspaceService) RemoveChatFile(c *gin.Context) {
	f, ok := s.chatFile(c)
	if !ok {
		return
	}
	if err := s.db.Exec(`UPDATE hex_chat_files SET removed=TRUE WHERE id=?`, f.ID).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	response.Success(c, 200, gin.H{"removedFromContext": true})
}
