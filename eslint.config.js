import js from '@eslint/js';
import globals from 'globals';

export default [
  { ignores: ['coverage/'] },
  js.configs.recommended,
  {
    languageOptions: { globals: globals.node },
    rules: {
      eqeqeq: 'error',
      'no-var': 'error',
      'prefer-const': 'error',
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
      'no-control-regex': 'off',
      // House rule: functions and closures only.
      'no-restricted-syntax': [
        'error',
        { selector: 'ClassDeclaration', message: 'Use functions, not classes.' },
        { selector: 'ClassExpression', message: 'Use functions, not classes.' },
        { selector: 'ThisExpression', message: 'Pass state in explicitly instead of using this.' },
      ],
    },
  },
];
