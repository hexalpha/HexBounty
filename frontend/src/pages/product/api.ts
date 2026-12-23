export const API = '/api/v1/hex/workspace';

export interface Chat {
    contextTokens: number;
    id: string;
    maxTokens: number;
    model: string;
    title: string;
    updatedAt: string;
}
export interface ChatFile {
    id: string;
    mime: string;
    name: string;
    pages: Array<{ page: number; text: string }>;
    sha256: string;
    size: number;
    warning?: string;
}
export interface ChatState {
    conversation: Chat;
    files: ChatFile[];
    messages: Message[];
}
export interface Message {
    content: string;
    createdAt?: string;
    error?: string;
    id: string;
    role: 'assistant' | 'user';
    sequence: number;
    sources: Source[];
    status: string;
    updatedAt: string;
}
export interface Model {
    contextWindow: number;
    default: boolean;
    id: string;
    name: string;
    provider: string;
    streaming: boolean;
    vision: boolean;
}
export interface Source {
    fileId: string;
    name: string;
    page: number;
    text: string;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
    const response = await fetch(API + path, {
        ...init,
        credentials: 'include',
        headers: {
            ...(init.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
            ...init.headers,
        },
    });
    const body = (await response.json()) as {
        data?: T;
        error?: string;
        msg?: string;
    };

    if (!response.ok) {
        throw new Error(body.msg || body.error || `Request failed (${response.status})`);
    }

    return body.data as T;
}

export const refreshHistory = () => window.dispatchEvent(new Event('hexbounty:history'));
