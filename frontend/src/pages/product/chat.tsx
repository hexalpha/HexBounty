import { ArrowUp, Check, Copy, FileText, LoaderCircle, Paperclip, Pencil, RefreshCw, Square, X } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router-dom';

import Markdown from '@/components/shared/markdown';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { useUser } from '@/providers/user-provider';

import { API, api, type ChatFile, type ChatState, type Message, type Model, refreshHistory } from './api';

export default function ChatPage() {
    const { chatId = '' } = useParams();
    const location = useLocation();

    return (
        <ChatConversation
            chatId={chatId}
            key={chatId || location.key}
        />
    );
}

function ChatConversation({ chatId }: { chatId: string }) {
    const navigate = useNavigate();
    const { authInfo } = useUser();
    const [conversation, setConversation] = useState<ChatState>();
    const [models, setModels] = useState<Model[]>([]);
    const [model, setModel] = useState('');
    const [draft, setDraft] = useState('');
    const [context, setContext] = useState(4096);
    const [maxTokens, setMaxTokens] = useState(2048);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [connected, setConnected] = useState(false);
    const [preview, setPreview] = useState<ChatFile>();
    const [editing, setEditing] = useState('');
    const [omitted, setOmitted] = useState(0);
    const [clockNow, setClockNow] = useState(0);
    const upload = useRef<HTMLInputElement>(null);
    const sendLock = useRef(false);
    const bottom = useRef<HTMLDivElement>(null);
    const activeChat = useRef(chatId);
    const draftKey = `hexbounty:draft:${authInfo?.user?.id || 'current'}:${chatId || 'new'}`;
    const selected = models.find((m) => m.id === model);
    const generating = conversation?.messages.some((m) => m.status === 'generating') || false;
    const activeGeneration = conversation?.messages.find((m) => m.status === 'generating');
    const activeGenerationId = activeGeneration?.id;
    const activeGenerationCreatedAt = activeGeneration?.createdAt;
    const elapsedSeconds = activeGenerationCreatedAt
        ? Math.max(0, Math.floor((clockNow - Date.parse(activeGenerationCreatedAt)) / 1000))
        : 0;

    useEffect(() => {
        if (!activeGenerationId) {
            return;
        }

        const immediate = window.setTimeout(() => setClockNow(Date.now()), 0);
        const timer = window.setInterval(() => setClockNow(Date.now()), 1000);

        return () => {
            window.clearTimeout(immediate);
            window.clearInterval(timer);
        };
    }, [activeGenerationId, activeGenerationCreatedAt]);
    useEffect(() => {
        if (selected) {
            window.dispatchEvent(
                new CustomEvent('hexbounty:model', { detail: { name: selected.name.split('/').at(-1) } }),
            );
        }
    }, [selected]);
    const load = useCallback(async (id: string, signal?: AbortSignal) => {
        const value = await api<ChatState>(`/chat/${id}`, { signal });

        if (activeChat.current !== id || signal?.aborted) {
            return;
        }

        setConversation((current) => {
            const newer = new Map(current?.conversation.id === id ? current.messages.map((m) => [m.id, m]) : []);

            return {
                ...value,
                messages: value.messages.map((m) => {
                    const n = newer.get(m.id);

                    return n && n.updatedAt > m.updatedAt ? n : m;
                }),
            };
        });
        setModel((current) => current || value.conversation.model);

        return value;
    }, []);
    useEffect(() => {
        const controller = new AbortController();
        void api<{ models: Model[] }>('/chat/models', {
            signal: controller.signal,
        })
            .then((result) => {
                setModels(result.models);
                setModel(
                    (current) => current || result.models.find((m) => m.default)?.id || result.models[0]?.id || '',
                );
            })
            .catch((reason) => {
                if (!controller.signal.aborted) {
                    setError(String(reason.message));
                }
            });

        return () => controller.abort();
    }, []);
    useEffect(() => {
        const draftTimer = window.setTimeout(() => setDraft(sessionStorage.getItem(draftKey) || ''), 0);

        if (!chatId) {
            return;
        }

        const controller = new AbortController();
        void load(chatId, controller.signal)
            .then((value) => {
                if (value && !controller.signal.aborted) {
                    setModel(value.conversation.model || models.find((m) => m.default)?.id || models[0]?.id || '');
                    setContext(value.conversation.contextTokens);
                    setMaxTokens(value.conversation.maxTokens);
                }
            })
            .catch((reason) => {
                if (!controller.signal.aborted) {
                    setError(String(reason.message));
                }
            });
        const stream = new EventSource(`${API}/chat/${chatId}/stream`, {
            withCredentials: true,
        });
        stream.onopen = () => setConnected(true);
        stream.onerror = () => setConnected(false);

        stream.onmessage = (event) => {
            const message = JSON.parse(event.data) as Message;
            setConversation((current) => {
                if (!current || current.conversation.id !== chatId) {
                    return current;
                }

                const messages = current.messages.filter((m) => m.id !== message.id);

                return {
                    ...current,
                    messages: [...messages, message].sort((a, b) => a.sequence - b.sequence),
                };
            });

            if (message.status !== 'generating') {
                refreshHistory();
            }
        };

        return () => {
            window.clearTimeout(draftTimer);
            controller.abort();
            stream.close();
            setConnected(false);
        };
        // Model selection belongs to the conversation, not a registry refresh.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [chatId, draftKey, load]);
    useEffect(() => {
        bottom.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }, [conversation?.messages]);

    const changeDraft = (value: string) => {
        setDraft(value);
        sessionStorage.setItem(draftKey, value);
    };

    const ensure = async () => {
        if (chatId) {
            return chatId;
        }

        const result = await api<ChatState>('/chat', {
            body: JSON.stringify({ model }),
            method: 'POST',
        });
        activeChat.current = result.conversation.id;
        setConversation(result);
        refreshHistory();

        return result.conversation.id;
    };

    const send = async (regenerate = false) => {
        if (sendLock.current || busy || generating) {
            return;
        }

        if (!regenerate && !draft.trim()) {
            return;
        }

        sendLock.current = true;
        setBusy(true);
        setError('');

        try {
            const id = await ensure();
            const result = await api<{ contextMessagesOmitted: number }>(`/chat/${id}/generate`, {
                body: JSON.stringify({
                    content: draft,
                    contextTokens: Math.min(context, selected?.contextWindow || context),
                    editMessageId: editing || undefined,
                    maxTokens,
                    model,
                    regenerate,
                    requestId: crypto.randomUUID().replaceAll('-', ''),
                }),
                method: 'POST',
            });
            setOmitted(result.contextMessagesOmitted);
            sessionStorage.removeItem(draftKey);
            setDraft('');
            setEditing('');
            await load(id);

            if (!chatId) {
                navigate(`/chat/${id}`);
            }

            refreshHistory();
        } catch (reason) {
            setError(reason instanceof Error ? reason.message : 'Message could not be sent');
        } finally {
            sendLock.current = false;
            setBusy(false);
        }
    };

    const attach = async (file?: File) => {
        if (!file) {
            return;
        }

        setBusy(true);
        setError('');

        try {
            const id = await ensure();
            const data = new FormData();
            data.append('file', file);
            const parsed = await api<ChatFile>(`/chat/${id}/files`, {
                body: data,
                method: 'POST',
            });
            await load(id);
            setPreview(parsed);

            if (!chatId) {
                navigate(`/chat/${id}`);
            }
        } catch (reason) {
            setError(reason instanceof Error ? reason.message : 'Upload failed');
        } finally {
            setBusy(false);

            if (upload.current) {
                upload.current.value = '';
            }
        }
    };

    return (
        <div
            className="hex-chat flex min-h-0 flex-1 flex-col"
            data-testid="chat-mode"
        >
            <div className="flex-1 overflow-y-auto px-4 pb-6 sm:px-8">
                {!conversation?.messages.length ? (
                    <div className="mx-auto flex max-w-2xl flex-col items-center gap-5 pt-[12vh] text-center">
                        <div className="hex-orbit">
                            <span>H</span>
                        </div>
                        <p className="text-xs tracking-[.3em] text-red-300 uppercase">Your private thinking space</p>
                        <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">
                            What would you like to explore?
                        </h1>
                        <p className="max-w-md text-sm leading-6 text-slate-400">
                            Think through an idea, understand code, or ask a question about your documents.
                        </p>
                        <div className="grid w-full gap-3 text-left sm:grid-cols-3">
                            {['Explain a technical concept', 'Review and explain code', 'Ask about a document'].map(
                                (text, i) => (
                                    <button
                                        className="hex-suggestion"
                                        key={text}
                                        onClick={() => {
                                            if (i === 2) {
                                                upload.current?.click();
                                            } else {
                                                changeDraft(text + ': ');
                                            }
                                        }}
                                    >
                                        <span className="text-red-300">0{i + 1}</span>
                                        <span>{text}</span>
                                    </button>
                                ),
                            )}
                        </div>
                    </div>
                ) : (
                    <div
                        aria-live="polite"
                        aria-relevant="additions text"
                        className="mx-auto max-w-3xl space-y-8 pt-8"
                    >
                        <h1 className="sr-only">{conversation.conversation.title}</h1>
                        {conversation.messages.map((message) => (
                            <article
                                className={
                                    message.role === 'user'
                                        ? 'ml-auto max-w-[90%] rounded-2xl border border-white/5 bg-[#202027] px-5 py-4'
                                        : 'group hex-answer'
                                }
                                key={message.id}
                            >
                                <div className="mb-2 flex items-center gap-2 text-xs font-medium text-slate-400">
                                    {message.role === 'assistant' && <span className="hex-mini-logo">H</span>}
                                    {message.role === 'user' ? 'You' : 'HexBounty'}
                                    {message.status === 'generating' && (
                                        <span className="flex items-center gap-1 text-red-300">
                                            <LoaderCircle className="size-3 animate-spin" /> Generating · {elapsedSeconds}s
                                        </span>
                                    )}
                                </div>
                                <div className="hex-message">
                                    <Markdown
                                        allowImages={false}
                                        copyCode
                                    >
                                        {message.content ||
                                            (message.status === 'generating'
                                                ? 'Waiting for the local model…'
                                                : 'No response content.')}
                                    </Markdown>
                                </div>
                                {message.error && (
                                    <p
                                        className="mt-3 text-xs text-amber-300"
                                        role="status"
                                    >
                                        {message.error}
                                    </p>
                                )}
                                {!!message.sources?.length && (
                                    <details className="mt-4 rounded-xl border border-white/10 p-3 text-xs text-slate-400">
                                        <summary className="cursor-pointer">
                                            Document sources · {message.sources.length} excerpts
                                        </summary>
                                        {message.sources.map((source, i) => (
                                            <div
                                                className="mt-3 border-t border-white/5 pt-3"
                                                key={`${source.fileId}-${source.page}-${i}`}
                                            >
                                                <strong className="text-slate-200">
                                                    {source.name} · page / section {source.page}
                                                </strong>
                                                <code className="mt-1 block break-all text-red-300">
                                                    [{source.fileId}:p
                                                    {source.page}]
                                                </code>
                                                <p className="mt-2 leading-5 whitespace-pre-wrap">{source.text}</p>
                                            </div>
                                        ))}
                                    </details>
                                )}
                                <div className="mt-3 flex gap-1 text-slate-500">
                                    <CopyText text={message.content} />
                                    {message.role === 'user' && (
                                        <Button
                                            aria-label="Edit message"
                                            disabled={generating || busy}
                                            onClick={() => {
                                                setEditing(message.id);
                                                changeDraft(message.content);
                                            }}
                                            size="sm"
                                            variant="ghost"
                                        >
                                            <Pencil className="size-3.5" />
                                        </Button>
                                    )}
                                    {message.role === 'assistant' && (
                                        <Button
                                            aria-label="Regenerate response"
                                            disabled={generating || busy}
                                            onClick={() => void send(true)}
                                            size="sm"
                                            variant="ghost"
                                        >
                                            <RefreshCw className="size-3.5" />
                                        </Button>
                                    )}
                                </div>
                            </article>
                        ))}
                        <div ref={bottom} />
                    </div>
                )}
            </div>
            <div className="hex-composer-wrap shrink-0 px-4 pb-4 sm:px-8">
                <div className="mx-auto max-w-3xl">
                    {error && (
                        <p
                            className="mb-3 rounded-xl border border-red-500/25 bg-red-500/5 p-3 text-sm text-red-200"
                            role="alert"
                        >
                            {error}
                        </p>
                    )}
                    {!!conversation?.files.length && (
                        <div className="mb-3 flex flex-wrap gap-2">
                            {conversation.files.map((file) => (
                                <button
                                    className="flex max-w-64 items-center gap-2 rounded-lg border border-white/10 bg-[#17171d] px-3 py-2 text-xs"
                                    key={file.id}
                                    onClick={() => setPreview(file)}
                                >
                                    <FileText className="size-3.5 text-red-300" />
                                    <span className="truncate">{file.name}</span>
                                    <span className="text-slate-500">{file.pages.length} sections</span>
                                </button>
                            ))}
                        </div>
                    )}
                    {editing && (
                        <div className="mb-2 flex items-center justify-between text-xs text-amber-300">
                            Editing this message starts a revised branch; earlier versions are retained.
                            <button
                                aria-label="Cancel edit"
                                onClick={() => {
                                    setEditing('');
                                    changeDraft('');
                                }}
                            >
                                <X className="size-4" />
                            </button>
                        </div>
                    )}
                    <form
                        className="hex-composer"
                        onSubmit={(event) => {
                            event.preventDefault();
                            void send();
                        }}
                    >
                        <Textarea
                            aria-label="Message HexBounty"
                            className="max-h-48 min-h-16 resize-y border-0 bg-transparent px-4 py-4 shadow-none focus-visible:ring-0"
                            maxLength={20000}
                            onChange={(event) => changeDraft(event.target.value)}
                            onKeyDown={(event) => {
                                if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
                                    event.preventDefault();

                                    if (!busy && !generating) {
                                        void send();
                                    }
                                }
                            }}
                            placeholder="Message HexBounty…"
                            value={draft}
                        />
                        <div className="flex flex-wrap items-center gap-2 px-3 pb-3">
                            <input
                                accept={
                                    '.pdf,.txt,.md,.markdown,.json,.csv,.docx' +
                                    (selected?.vision ? ',.png,.jpg,.jpeg,.webp' : '')
                                }
                                className="hidden"
                                onChange={(event) => void attach(event.target.files?.[0])}
                                ref={upload}
                                type="file"
                            />
                            <Button
                                aria-label="Attach file"
                                disabled={busy || generating}
                                onClick={() => upload.current?.click()}
                                size="icon"
                                type="button"
                                variant="ghost"
                            >
                                <Paperclip className="size-4" />
                            </Button>
                            <select
                                aria-label="Conversation model"
                                className="hex-select max-w-56 text-xs"
                                disabled={generating}
                                onChange={(event) => setModel(event.target.value)}
                                value={model}
                            >
                                {!models.length && <option value="">Model unavailable</option>}
                                {models.map((m) => (
                                    <option
                                        key={m.id}
                                        value={m.id}
                                    >
                                        {m.name.split('/').at(-1)}
                                        {m.vision ? ' · Vision' : ''}
                                    </option>
                                ))}
                            </select>
                            <details className="relative text-xs text-slate-400">
                                <summary className="cursor-pointer p-2">Context</summary>
                                <div className="absolute bottom-10 z-30 w-64 space-y-3 rounded-xl border border-white/10 bg-[#19191f] p-4 shadow-xl">
                                    <label className="block">
                                        Context window
                                        <select
                                            className="hex-select mt-1 w-full"
                                            onChange={(e) => setContext(Number(e.target.value))}
                                            value={context}
                                        >
                                            {[1024, 2048, 4096, 8192]
                                                .filter((n) => n <= (selected?.contextWindow || 4096))
                                                .map((n) => (
                                                    <option key={n}>{n}</option>
                                                ))}
                                        </select>
                                    </label>
                                    <label className="block">
                                        Maximum response tokens
                                        <select
                                            className="hex-select mt-1 w-full"
                                            onChange={(e) => setMaxTokens(Number(e.target.value))}
                                            value={maxTokens}
                                        >
                                            {[128, 256, 512, 1024, 2048, 3072, 4096]
                                                .filter((n) => n <= context / 2)
                                                .map((n) => (
                                                    <option key={n}>{n}</option>
                                                ))}
                                        </select>
                                    </label>
                                    <p>
                                        Older messages are compacted into verbatim excerpts when the context budget
                                        fills. Original messages remain saved.
                                    </p>
                                </div>
                            </details>
                            <div className="flex-1" />
                            {generating ? (
                                <Button
                                    aria-label="Stop generation"
                                    onClick={() =>
                                        void api(`/chat/${chatId}/stop`, {
                                            method: 'POST',
                                        }).catch((reason) => setError(reason.message))
                                    }
                                    size="icon"
                                    type="button"
                                >
                                    <Square className="size-4" />
                                </Button>
                            ) : (
                                <Button
                                    aria-label="Send message"
                                    disabled={busy || !model || !draft.trim()}
                                    size="icon"
                                    type="submit"
                                >
                                    {busy ? (
                                        <LoaderCircle className="size-4 animate-spin" />
                                    ) : (
                                        <ArrowUp className="size-4" />
                                    )}
                                </Button>
                            )}
                        </div>
                    </form>
                    <p className="mt-2 text-center text-[11px] text-slate-500">
                        {omitted > 0 ? `${omitted} earlier messages compacted for model context; originals remain saved. ` : ''}
                        {chatId && !connected ? 'Reconnecting to saved messages. ' : ''}
                        Private conversation · No security tools in Chat ·{' '}
                        {selected?.vision ? 'Vision-capable model' : 'Text-only model'}
                    </p>
                </div>
            </div>
            {preview && (
                <div
                    aria-label={`Extracted content: ${preview.name}`}
                    aria-modal="true"
                    className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
                    onClick={() => setPreview(undefined)}
                    role="dialog"
                >
                    <div
                        className="max-h-[85vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-white/10 bg-[#121217] p-6"
                        onClick={(e) => e.stopPropagation()}
                    >
                        <div className="flex items-start justify-between gap-4">
                            <h2 className="font-semibold">{preview.name}</h2>
                            <Button
                                aria-label="Close document preview"
                                onClick={() => setPreview(undefined)}
                                size="icon"
                                variant="ghost"
                            >
                                <X className="size-4" />
                            </Button>
                        </div>
                        <p className="mt-2 text-xs text-amber-200">{preview.warning}</p>
                        <p className="mt-2 text-[10px] break-all text-slate-500">SHA-256 {preview.sha256}</p>
                        {preview.pages.map((page) => (
                            <section
                                className="mt-5 border-t border-white/10 pt-4"
                                key={page.page}
                            >
                                <h3 className="mb-2 text-xs font-medium text-red-300">Page / section {page.page}</h3>
                                <pre className="text-xs leading-6 break-words whitespace-pre-wrap text-slate-300">
                                    {page.text}
                                </pre>
                            </section>
                        ))}
                        <a
                            className="mt-4 inline-block text-xs text-red-300"
                            href={`${API}/chat/${chatId}/files/${preview.id}/content`}
                        >
                            Download extracted text / image
                        </a>
                        <Button
                            className="ml-4"
                            onClick={() =>
                                void api(`/chat/${chatId}/files/${preview.id}`, { method: 'DELETE' })
                                    .then(() => {
                                        setPreview(undefined);
                                        void load(chatId);
                                    })
                                    .catch((reason) => setError(reason.message))
                            }
                            size="sm"
                            variant="ghost"
                        >
                            Remove from context
                        </Button>
                    </div>
                </div>
            )}
        </div>
    );
}

function CopyText({ text }: { text: string }) {
    const [copied, setCopied] = useState(false);

    return (
        <Button
            aria-label="Copy message"
            onClick={() =>
                void navigator.clipboard.writeText(text).then(() => {
                    setCopied(true);
                    window.setTimeout(() => setCopied(false), 1500);
                })
            }
            size="sm"
            variant="ghost"
        >
            {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
        </Button>
    );
}
