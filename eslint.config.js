import tseslint from '@typescript-eslint/eslint-plugin'
import prettier from 'eslint-config-prettier/flat'
import { defineConfig } from 'eslint/config'

export default defineConfig([
  { ignores: ['dist/', 'public/dist/'] },
  {
    files: ['src/**/*.ts', 'src/**/*.tsx'],
    extends: [tseslint.configs['flat/recommended']],
  },
  prettier,
])
