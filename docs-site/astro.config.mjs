import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import fs from 'node:fs';

const catalog = JSON.parse(fs.readFileSync(new URL('./src/generated/catalog.json', import.meta.url), 'utf8'));
const link = (label, slug) => ({ label, slug });
const domain = (label, id) => ({
  label,
  collapsed: true,
  items: [link('Overview', id), ...catalog.research.filter(item => item.domain === id).sort((a, b) => a.order - b.order)
    .map(item => link(item.navTitle, item.url.replace(/^\/|\/$/g, '')))],
});
const cert = (label, id, pages) => ({
  label, collapsed: true,
  items: [link('Overview', `docs/certification-notes/${id}`), ...pages.map(([name, page]) => link(name, `docs/certification-notes/${id}/${page}`))],
});

export default defineConfig({
  site: 'https://docs.jasonachkardiab.com',
  trailingSlash: 'always',
  integrations: [starlight({
    title: 'Cybersecurity Writeups',
    routeMiddleware: './src/toc.ts',
    description: 'Deep-dive research, threat models, and defensive architecture for cloud-native security',
    social: [{ icon: 'github', label: 'Source code', href: 'https://github.com/jasonachkar/cybersecurity-writeups' }],
    customCss: [
      '@fontsource-variable/archivo/wdth.css',
      '@fontsource-variable/source-serif-4/opsz.css',
      '@fontsource-variable/source-serif-4/opsz-italic.css',
      '@fontsource-variable/jetbrains-mono',
      './src/styles/theme.css',
    ],
    components: {
      Header: './src/components/Header.astro',
      Search: './src/components/Search.astro',
      ThemeSelect: './src/components/ThemeToggle.astro',
      Sidebar: './src/components/Sidebar.astro',
      PageTitle: './src/components/PageTitle.astro',
      MarkdownContent: './src/components/MarkdownContent.astro',
    },
    tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 3 },
    sidebar: [
      { label: 'Start here', items: [{ label: 'Home', link: '/' }, link('All research', 'research')] },
      domain('Cloud Security', 'cloud-security'),
      domain('Application Security', 'appsec'),
      domain('AI Security', 'ai-security'),
      domain('Linux Security', 'linux-security'),
      domain('DevSecOps', 'devsecops'),
      domain('Threat Intelligence', 'threat-intel'),
      { label: 'Vulnerability research', collapsed: true, items: [
        link('Overview', 'vulnerability-research'), link('Methodology', 'vulnerability-research/methodology'),
        link('MCP-style tool SSRF', 'vulnerability-research/mcp-tool-ssrf'),
        link('Multi-tenant BOLA', 'vulnerability-research/api-bola-multi-tenant'),
        link('CI/CD identity escalation', 'vulnerability-research/cicd-identity-escalation'),
      ] },
      { label: 'Research methodology', collapsed: true, items: [
        link('Overview', 'research-methodology'), link('Evidence standards', 'research-methodology/evidence-standards'),
        link('Research index', 'research-methodology/research-index'), link('Open questions', 'research-methodology/open-questions'),
      ] },
      { label: 'Labs', collapsed: true, items: [link('Overview', 'labs'), ...[...catalog.labs].sort((a, b) => a.order - b.order).map(lab => link(lab.navTitle, `labs/${lab.id}`))] },
      { label: 'Scripts', collapsed: true, items: [link('Overview', 'scripts'), ...catalog.scriptCategories.map(c => link(c.title, `scripts/${c.id}`))] },
      { label: 'Study notes', collapsed: true, items: [
        link('Overview', 'study-notes'),
        cert('AZ-900', 'az-900', [['Domain 1: Cloud concepts', 'domain-1-concepts'], ['Domain 2: Architecture and services', 'domain-2-architecture-services'], ['Domain 3: Management and governance', 'domain-3-management-governance']]),
        cert('SC-500', 'sc-500', [['Domain 1: Identity', 'domain-1-identity'], ['Domain 2: Storage and networking', 'domain-2-storage-networking'], ['Domain 3: Secure compute', 'domain-3-secure-compute'], ['Domain 4: Manage and monitor posture', 'domain-4-manage-monitor-posture']]),
        link('Security+', 'docs/certification-notes/security-plus'),
        link('Google Cybersecurity', 'docs/certification-notes/google-cybersecurity'),
      ] },
      link('About', 'about'),
    ],
  })],
});
