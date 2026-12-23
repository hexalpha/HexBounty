import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { expect, it } from 'vitest';

import Editor, { initialBrowserPolicy } from './browser-policy';
it('requires interactive opt-in and keeps typed control authorization explicit', async () => {
    const user = userEvent.setup();

    function Form() {
        const [policy, setPolicy] = useState(initialBrowserPolicy);

        return (
            <>
                <Editor
                    onChange={setPolicy}
                    policy={policy}
                />
                <output data-slot="grant">{JSON.stringify(policy)}</output>
            </>
        );
    }

    render(<Form />);
    expect(screen.queryByRole('button', { name: 'Add permitted browser action' })).not.toBeInTheDocument();
    await user.click(
        screen.getByLabelText('Enable actual JavaScript and browser interactions through the scoped network broker'),
    );
    await user.selectOptions(screen.getByLabelText('Browser action 1'), 'fill');
    await user.type(screen.getByLabelText('Element ID 1'), '#query');
    await user.type(screen.getByLabelText('Approved test value 1'), 'owned-test');
    expect(JSON.parse(screen.getByTestId('grant').textContent!)).toMatchObject({
        actions: [{ id: 'observe', selector: '#query', type: 'fill', value: 'owned-test' }],
        enabled: true,
    });
    await user.selectOptions(screen.getByLabelText('Browser action 1'), 'snapshot');
    expect(JSON.parse(screen.getByTestId('grant').textContent!).actions).toEqual([{ id: 'observe', type: 'snapshot' }]);
});
