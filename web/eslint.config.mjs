// Flat config for ESLint 9. Next.js 16 removed `next lint`, so `npm run lint`
// runs the ESLint CLI directly. Same rule set as the former .eslintrc.json
// (`next/core-web-vitals`).
import { defineConfig, globalIgnores } from 'eslint/config'
import nextVitals from 'eslint-config-next/core-web-vitals'

export default defineConfig([
  ...nextVitals,
  globalIgnores(['.next/**', 'out/**', 'build/**', 'next-env.d.ts']),
])
