import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';

export type BrowserAction = {
    id: string;
    milliseconds?: number;
    selector?: string;
    type: string;
    url?: string;
    value?: string;
};
export type BrowserPolicy = { actions: BrowserAction[]; aiActions: boolean; enabled: boolean; maxActions: number };
export const initialBrowserPolicy: BrowserPolicy = {
    actions: [{ id: 'observe', type: 'snapshot' }],
    aiActions: true,
    enabled: false,
    maxActions: 8,
};

export default function BrowserPolicyEditor({
    onChange,
    policy,
}: {
    onChange: (value: BrowserPolicy) => void;
    policy: BrowserPolicy;
}) {
    const update = (index: number, patch: Partial<BrowserAction>) =>
        onChange({ ...policy, actions: policy.actions.map((a, i) => (i === index ? { ...a, ...patch } : a)) });

    return (
        <fieldset className="space-y-3 rounded border p-3">
            <legend>Interactive browser authorization</legend>
            <label className="flex gap-2">
                <input
                    checked={policy.enabled}
                    onChange={(e) => onChange({ ...policy, enabled: e.target.checked })}
                    type="checkbox"
                />
                Enable actual JavaScript and browser interactions through the scoped network broker
            </label>
            {policy.enabled && (
                <>
                    <p className="text-muted-foreground text-sm">
                        Every request is revalidated. No direct browser network, shell, arbitrary automation scripts,
                        file uploads or credential entry. Session credentials use the private session input.
                    </p>
                    <label className="flex gap-2">
                        <input
                            checked={policy.aiActions}
                            onChange={(e) => onChange({ ...policy, aiActions: e.target.checked })}
                            type="checkbox"
                        />
                        Heretic may select and order only these initially approved actions
                    </label>
                    {policy.actions.map((action, index) => (
                        <div
                            className="grid gap-2 rounded border p-2"
                            key={action.id}
                        >
                            <span>{action.id}</span>
                            <select
                                aria-label={`Browser action ${index + 1}`}
                                onChange={(e) => {
                                    const type = e.target.value;
                                    onChange({
                                        ...policy,
                                        actions: policy.actions.map((a, i) =>
                                            i !== index
                                                ? a
                                                : {
                                                      id: a.id,
                                                      type,
                                                      ...(['click', 'fill', 'press'].includes(type)
                                                          ? { selector: '' }
                                                          : {}),
                                                      ...(['navigate', 'post', 'tab'].includes(type)
                                                          ? { url: '' }
                                                          : {}),
                                                      ...(type === 'fill' ? { value: '' } : {}),
                                                      ...(type === 'press' ? { value: 'Enter' } : {}),
                                                      ...(type === 'wait' ? { milliseconds: 100 } : {}),
                                                  },
                                        ),
                                    });
                                }}
                                value={action.type}
                            >
                                {['snapshot', 'navigate', 'click', 'fill', 'press', 'wait', 'tab', 'post'].map(
                                    (type) => (
                                        <option key={type}>{type}</option>
                                    ),
                                )}
                            </select>
                            {['click', 'fill', 'press'].includes(action.type) && (
                                <Input
                                    aria-label={`Element ID ${index + 1}`}
                                    onChange={(e) => update(index, { selector: e.target.value })}
                                    placeholder="Exact element ID, e.g. #search"
                                    value={action.selector || ''}
                                />
                            )}
                            {['navigate', 'post', 'tab'].includes(action.type) && (
                                <Input
                                    aria-label={`Navigation URL ${index + 1}`}
                                    onChange={(e) => update(index, { url: e.target.value })}
                                    placeholder="Exact authorized URL"
                                    value={action.url || ''}
                                />
                            )}
                            {action.type === 'fill' && (
                                <Input
                                    aria-label={`Approved test value ${index + 1}`}
                                    maxLength={120}
                                    onChange={(e) => update(index, { value: e.target.value })}
                                    placeholder="Benign test value; no credentials"
                                    value={action.value || ''}
                                />
                            )}
                            {action.type === 'press' && (
                                <select
                                    aria-label={`Approved key ${index + 1}`}
                                    onChange={(e) => update(index, { value: e.target.value })}
                                    value={action.value}
                                >
                                    {['Enter', 'Tab', 'Escape'].map((key) => (
                                        <option key={key}>{key}</option>
                                    ))}
                                </select>
                            )}
                            {action.type === 'wait' && (
                                <Input
                                    aria-label={`Wait milliseconds ${index + 1}`}
                                    max={1000}
                                    min={0}
                                    onChange={(e) => update(index, { milliseconds: Number(e.target.value) })}
                                    type="number"
                                    value={action.milliseconds || 0}
                                />
                            )}
                            <Button
                                onClick={() =>
                                    onChange({ ...policy, actions: policy.actions.filter((_, i) => i !== index) })
                                }
                                type="button"
                                variant="outline"
                            >
                                Remove {action.id}
                            </Button>
                        </div>
                    ))}
                    <Button
                        disabled={policy.actions.length >= 8}
                        onClick={() =>
                            onChange({
                                ...policy,
                                actions: [
                                    ...policy.actions,
                                    { id: 'step-' + Date.now().toString(36), type: 'snapshot' },
                                ],
                            })
                        }
                        type="button"
                        variant="outline"
                    >
                        Add permitted browser action
                    </Button>
                </>
            )}
        </fieldset>
    );
}
