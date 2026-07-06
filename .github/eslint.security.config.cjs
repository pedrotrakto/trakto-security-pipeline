const path = require("path");
const { createRequire } = require("module");

const requireTools = createRequire(
  path.join(__dirname, "eslint-tools", "package.json"),
);

module.exports = [
  {
    files: ["**/*.{ts,tsx}"],
    ignores: [
      "**/node_modules/**",
      "**/dist/**",
      "**/build/**",
      "**/*.spec.ts",
      "**/*.spec.tsx",
      "**/.github/eslint-tools/**",
    ],
    languageOptions: {
      parser: requireTools("@typescript-eslint/parser"),
      parserOptions: {
        ecmaVersion: 2022,
        sourceType: "module",
      },
    },
    plugins: {
      security: requireTools("eslint-plugin-security"),
    },
    rules: {
      "security/detect-eval-with-expression": "error",
      "security/detect-non-literal-regexp": "warn",
      "security/detect-non-literal-require": "warn",
      "security/detect-unsafe-regex": "error",
      "security/detect-child-process": "warn",
      "security/detect-object-injection": "off",
    },
  },
];
