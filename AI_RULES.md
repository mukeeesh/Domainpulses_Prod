# AI Rules

## Tech stack
- **React 18** with functional components and hooks for the browser UI.
- **TypeScript** for application code; keep types explicit at API and component boundaries.
- **Vite 7** for development and production bundling.
- **Tailwind CSS 3** for responsive layout, spacing, colors, and component styling; follow the existing design tokens in `src/index.css` and `tailwind.config.js`.
- **Supabase JS v2** for browser-side authentication and data access using the configured URL and anon key.
- **Supabase PostgreSQL** for persisted application data, with schema changes managed as SQL migrations under `supabase/migrations/`.
- **Supabase Edge Functions (Deno)** for trusted server-side operations and integrations; never expose service-role credentials or third-party secrets in frontend code.
- **Lucide React** for interface icons.
- **ESLint, TypeScript checks, and the existing test suite** for code quality and regression verification.

## Library and implementation rules
- Use React and TypeScript for UI and application logic. Keep source code in `src/`, pages in `src/pages/`, reusable components in `src/components/`, and shared browser utilities in `src/lib/`.
- Keep route handling in `src/App.tsx`, consistent with the current app. Do not introduce another routing system unless explicitly requested.
- Use Tailwind utility classes for styling. Reuse the app's existing CSS variables and patterns rather than adding another styling framework or ad hoc global CSS.
- Use `lucide-react` for icons; do not add an icon package or use emoji as interface icons.
- Use `@supabase/supabase-js` through the existing client in `src/lib/supabase.ts` and API helpers in `src/lib/api.ts`. Keep privileged operations in Supabase Edge Functions and enforce authorization server-side.
- Put database schema changes in a new, appropriately named SQL migration. Do not modify old migrations to represent new schema changes.
- Use browser-native APIs for simple tasks when sufficient. Avoid adding dependencies unless an existing library cannot reasonably meet the requirement.
- Preserve existing component conventions and design. Make focused changes, avoid unrelated refactors, and do not add placeholders or TODOs.
- After code changes, run the relevant TypeScript checks and tests; keep changes compatible with the existing Vite build and ESLint setup.
