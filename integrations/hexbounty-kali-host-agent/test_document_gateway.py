import base64,io,json,unittest
from reportlab.pdfgen import canvas
from pypdf import PdfReader,PdfWriter
import document_gateway
class DocumentTests(unittest.TestCase):
    def pdf(self,text=True):
        out=io.BytesIO();c=canvas.Canvas(out,invariant=1)
        if text:c.drawString(60,700,'Page one: owned document')
        else:c.rect(60,600,100,100,fill=1)
        c.showPage()
        if text:c.drawString(60,700,'Page two: ORCHID-742')
        c.save();return out.getvalue()
    def test_real_multipage_pdf_extraction_uses_original_pages(self):
        r=document_gateway.run('extract',{'name':'owned.pdf','data':base64.b64encode(self.pdf()).decode()})
        self.assertEqual([p['page']for p in r['pages']],[1,2]);self.assertIn('ORCHID-742',r['pages'][1]['text'])
    def test_scanned_pdf_is_not_claimed_as_extracted_or_vision(self):
        r=document_gateway.run('extract',{'name':'scan.pdf','data':base64.b64encode(self.pdf(False)).decode()})
        self.assertEqual(r['pages'],[]);self.assertIn('OCR was not performed',r['warning'])
    def test_encrypted_and_malformed_pdf_fail_closed(self):
        reader=PdfReader(io.BytesIO(self.pdf()));writer=PdfWriter();writer.append_pages_from_reader(reader);writer.encrypt('not-an-operator-secret');out=io.BytesIO();writer.write(out)
        for value in [out.getvalue(),b'%PDF-malformed']:
            with self.assertRaises(ValueError):document_gateway.run('extract',{'name':'bad.pdf','data':base64.b64encode(value).decode()})
    def test_pdf_is_text_based_and_byte_stable(self):
        report={'title':'Owned assessment','reproductionSummary':'Real recorded checks only','id':'owned','evidence':['receipt:owned'],'severity':'info'}
        a=document_gateway.run('report',{'report':report});b=document_gateway.run('report',{'report':report});self.assertEqual(a,b)
        pdf=PdfReader(io.BytesIO(base64.b64decode(a['pdf'])));self.assertIn('Real recorded checks only',''.join(p.extract_text()for p in pdf.pages))
    def test_work_pdf_summary_is_not_iterated_as_characters_and_legacy_stays_stable(self):
        report={'title':'Owned browser report','id':'owned-browser','createdAt':'2026-11-14T16:00:00Z',
                'reproductionSummary':json.dumps({'browserActions':'3 actual action receipts; immutable evidence retained'})}
        legacy=document_gateway.run('report',{'report':report})
        report['_hexPdfVersion']=2
        current=document_gateway.run('report',{'report':report})
        text=''.join(p.extract_text()for p in PdfReader(io.BytesIO(base64.b64decode(current['pdf']))).pages)
        self.assertIn('3 actual action receipts; immutable evidence retained',text)
        self.assertLess(text.count('No entries recorded.'),20)
        del report['_hexPdfVersion']
        self.assertEqual(legacy,document_gateway.run('report',{'report':report}))
    def test_arbitrary_command_and_file_path_fields_rejected(self):
        for mode,message in [('shell',{}),('extract',{'name':'x','data':'','path':'/path/to/private-ssh/id_rsa'}),('report',{'report':{},'command':'id'})]:
            with self.assertRaises(ValueError):document_gateway.run(mode,message)
