import { defineEcConfig } from '@astrojs/starlight/expressive-code';
import { pluginLineNumbers } from '@expressive-code/plugin-line-numbers';

export default defineEcConfig({
  themes: ['github-dark-default'],
  useStarlightUiThemeColors: false,
  plugins: [pluginLineNumbers()],
  defaultProps: { showLineNumbers: false },
  styleOverrides: {
    borderRadius: '10px',
    borderColor: 'var(--code-edge)',
    codeBackground: '#141416',
    codeFontFamily: "'JetBrains Mono Variable', ui-monospace, monospace",
    codeFontSize: '0.8125rem',
    codeLineHeight: '1.7',
    uiFontFamily: "'Archivo Variable', system-ui, sans-serif",
    frames: {
      editorBackground: '#141416',
      terminalBackground: '#141416',
      editorTabBarBackground: '#222225',
      terminalTitlebarBackground: '#222225',
      editorActiveTabBackground: '#141416',
      editorActiveTabIndicatorTopColor: '#ffffff',
      editorTabBarBorderBottomColor: '#333338',
      terminalTitlebarBorderBottomColor: '#333338',
      shadowColor: 'transparent',
    },
  },
});
