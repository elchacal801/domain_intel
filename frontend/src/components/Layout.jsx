import { useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { Shield, Github, Info, Clock } from 'lucide-react';
import GlobalSearch from './GlobalSearch';
import ErrorBoundary from './ErrorBoundary';
import AboutModal from './AboutModal';
import { useData } from '@/context/DataContext';

const NAV_ITEMS = [
  { to: '/matches', label: 'Matches' },
  { to: '/investigate', label: 'Investigate' },
  { to: '/clusters', label: 'Clusters' },
  { to: '/briefing', label: 'Intel Briefing' },
];

const STALE_AFTER_DAYS = 3;

/** Whole days since the data was collected, or null when unknown. */
function daysOld(lastUpdated) {
  const t = Date.parse(lastUpdated || '');
  return Number.isNaN(t) ? null : Math.floor((Date.now() - t) / 86400000);
}

export default function Layout() {
  const { loading, stats } = useData();
  const location = useLocation();
  const [aboutOpen, setAboutOpen] = useState(false);
  const age = daysOld(stats?.last_updated);

  return (
    <div className="min-h-screen flex flex-col" style={{ background: 'var(--bg-body)' }}>
      {/* Nav */}
      <nav className="sticky top-0 z-50 border-b border-border-subtle"
        style={{ background: 'var(--bg-nav)', backdropFilter: 'blur(24px) saturate(1.2)' }}
      >
        <div className="mx-auto flex max-w-screen-2xl flex-wrap items-center justify-between gap-y-2 px-5 py-2.5">
          <div className="contents sm:flex sm:items-center sm:gap-7">
            <div className="flex items-center gap-2.5 whitespace-nowrap">
              <Shield className="h-5 w-5" style={{ color: 'var(--text-muted)' }} strokeWidth={2} />
              <span className="text-base font-normal tracking-tight" style={{ color: 'var(--text-primary)' }}>
                Domain Intel
              </span>
            </div>
            <div className="order-last flex w-full gap-1 overflow-x-auto whitespace-nowrap sm:order-none sm:w-auto">
              {NAV_ITEMS.map(item => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    `rounded-md px-3 py-1.5 text-xs font-medium transition-all duration-200 ${isActive ? 'nav-link-active' : 'nav-link-inactive'
                    }`
                  }
                >
                  {item.label}
                </NavLink>
              ))}
            </div>
          </div>
          <div className="flex items-center gap-3">
            <GlobalSearch />
            <button onClick={() => setAboutOpen(true)} className="theme-toggle" title="About">
              <Info className="h-3.5 w-3.5" />
            </button>
            <a
              href="https://github.com/elchacal801/domain_intel"
              target="_blank"
              rel="noopener noreferrer"
              className="theme-toggle"
              title="View on GitHub"
            >
              <Github className="h-3.5 w-3.5" />
            </a>
          </div>
        </div>
      </nav>

      {age !== null && age > STALE_AFTER_DAYS && (
        <div role="status" className="border-b border-border-subtle px-5 py-2 text-xs"
          style={{ background: 'rgba(234, 179, 8, 0.08)', color: 'var(--text-primary)' }}
        >
          <div className="mx-auto flex max-w-screen-2xl items-center gap-2">
            <Clock className="h-3.5 w-3.5 shrink-0" style={{ color: '#eab308' }} />
            <span>
              This data is {age} days old (collected {new Date(stats.last_updated).toLocaleDateString('en-US', {
                year: 'numeric', month: 'long', day: 'numeric',
              })}). Domains change hands quickly, so check anything here before acting on it.
            </span>
          </div>
        </div>
      )}

      {/* Main */}
      <main className="mx-auto w-full max-w-screen-2xl flex-1 px-5 py-5">
        {loading ? (
          <div className="flex h-80 items-center justify-center">
            <div className="flex flex-col items-center gap-4">
              <div className="h-8 w-8 animate-spin rounded-full border-2 border-t-white/50" style={{ borderColor: 'var(--border-subtle)', borderTopColor: 'var(--text-muted)' }} />
              <span className="text-xs" style={{ color: 'var(--text-muted)' }}>Loading intelligence...</span>
            </div>
          </div>
        ) : (
          <div className="animate-fade-in">
            <ErrorBoundary key={location.pathname}>
              <Outlet />
            </ErrorBoundary>
          </div>
        )}
      </main>

      {/* Footer */}
      <footer className="border-t px-5 py-3" style={{ borderColor: 'var(--border-subtle)' }}>
        <div className="mx-auto flex max-w-screen-2xl items-center justify-between">
          <span className="text-[10px]" style={{ color: 'var(--text-muted)' }}>
            Domain Intelligence Platform
          </span>
          {stats?.last_updated && (
            <span className="text-[10px]" style={{ color: 'var(--text-muted)' }}>
              Data: {new Date(stats.last_updated).toLocaleDateString('en-US', {
                year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
              })}
            </span>
          )}
        </div>
      </footer>

      <AboutModal open={aboutOpen} onClose={() => setAboutOpen(false)} />
    </div>
  );
}
