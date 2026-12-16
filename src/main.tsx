import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { getSupabaseConfig } from './lib/supabaseConfig';
import './index.css';

const root = createRoot(document.getElementById('root')!);

async function bootstrap() {
  if (!getSupabaseConfig()) {
    root.render(
      <main className="flex min-h-screen items-center justify-center bg-slate-950 px-6 text-slate-100">
        <section className="max-w-xl rounded-2xl border border-slate-700 bg-slate-900 p-8 shadow-xl">
          <h1 className="text-xl font-semibold">Supabase configuration required</h1>
          <p className="mt-3 text-slate-300">
            Set valid Vite environment variables <code>VITE_SUPABASE_URL</code> and{' '}
            <code>VITE_SUPABASE_ANON_KEY</code>, then reload the preview. The anon key is public;
            never use a service-role key in the browser.
          </p>
        </section>
      </main>
    );
    return;
  }

  const [{ default: App }, { AppProvider }] = await Promise.all([
    import('./App.tsx'),
    import('./lib/theme'),
  ]);

  root.render(
    <StrictMode>
      <AppProvider>
        <App />
      </AppProvider>
    </StrictMode>
  );
}

void bootstrap();
