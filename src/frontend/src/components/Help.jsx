import '../styles/Help.css';
import { NavLink } from 'react-router-dom';

function Help() {
    const currentHost = window.location.origin;

    return (
        <main className="container generator-shell help-shell">
            <div className="header page-header">
                <div>
                    <p className="eyebrow">Good to know</p>
                    <h1>Help</h1>
                </div>
                <div className="nav-links">
                    <NavLink to="/" className="custom-link">
                        Home
                    </NavLink>
                </div>
            </div>

            <hr className="my-0" />

            <section className="help-content" aria-label="Password generator help">
                <p className="help-intro">A few quick ways to use the password generator.</p>
                <div className="help-card">
                    <p>Generate multiple passwords (1 - 1000) by adding <code>{`?num=`}</code> to your URL:</p>
                    <span className="link-icon">Example: 🔗</span> <a className="custom-link-url" href={`${currentHost}?num=50`}><code>{`${currentHost}?num=50`}</code></a>
                </div>

                <div className="help-card">
                    <p>Generate plain JSON output by adding <code>{`/json`}</code> to your URL:</p>
                    <span className="link-icon">Example: 🔗</span> <a className="custom-link-url" href={`${currentHost}/json`}><code>{`${currentHost}/json`}</code></a>
                </div>

                <div className="help-card">
                    <p>Generate multiple JSON passwords by adding <code>{`/json?num=`}</code> to your URL:</p>
                    <span className="link-icon">Example: 🔗</span> <a className="custom-link-url" href={`${currentHost}/json?num=50`}><code>{`${currentHost}/json?num=50`}</code></a>
                </div>
            </section>
        </main>

    );
}

export default Help;