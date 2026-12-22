import PropTypes from 'prop-types';
import { useState } from 'react';

PasswordTable.propTypes = {
    passwords: PropTypes.array.isRequired,
};

function PasswordTable({ passwords }) {
    const [highlightedColumn, setHighlightedColumn] = useState(null);
    const [copyNotification, setCopyNotification] = useState(null);

    const handleCopyClick = (text) => {
        const combinedText = text.join('\n');
        navigator.clipboard.writeText(combinedText)
            .then(() => {
                setCopyNotification('Text copied to clipboard!');
                setTimeout(() => {
                    setCopyNotification(null);
                }, 2000);
            })
            .catch((err) => {
                setCopyNotification(`Error coping text to clipboard: ${err}`)
            });
    };

    const generatedPasswords = passwords.map(password => password.Xkcd);
    const originalPasswords = passwords.map(password => password.Original);

    return (
        <div className="table-card">
            {copyNotification && (
            <div className={`copy-notification ${copyNotification ? 'show' : ''}`}>
                {copyNotification}
            </div>
            )}
            <table className="password-table">
                <thead>
                    <tr>
                        <th className="generated">
                            <span>Password</span>
                            <button
                                type="button"
                                className="copy-icon"
                                aria-label="Copy generated passwords"
                                title="Copy generated passwords"
                                onClick={() => handleCopyClick(generatedPasswords)}
                                onMouseEnter={() => setHighlightedColumn('generated')}
                                onMouseLeave={() => setHighlightedColumn(null)}
                            >
                                &#128203;
                            </button>
                        </th>
                        <th className="original">
                            <span>Original</span>
                            <button
                                type="button"
                                className="copy-icon"
                                aria-label="Copy original passwords"
                                title="Copy original passwords"
                                onClick={() => handleCopyClick(originalPasswords)}
                                onMouseEnter={() => setHighlightedColumn('original')}
                                onMouseLeave={() => setHighlightedColumn(null)}
                            >
                                &#128203;
                            </button>
                        </th>
                    </tr>
                </thead>
                <tbody>
                    {passwords.map((password, index) => (
                        <tr key={index}>
                            <td className={`generated ${highlightedColumn === 'generated' ? 'highlighted' : ''}`}>{password.Xkcd}</td>
                            <td className={`original ${highlightedColumn === 'original' ? 'highlighted' : ''}`}>{password.Original}</td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}


export default PasswordTable;