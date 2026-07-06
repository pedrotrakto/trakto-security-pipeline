# Security Pipeline — Trakto

Pipeline de segurança padronizado para repositórios da **Trakto**, executado via **GitHub Actions**.  
Ele analisa cada push e pull request, publica um relatório legível e **bloqueia o merge** quando encontra vulnerabilidades não tratadas.

> **Objetivo:** garantir que nenhum código com falhas conhecidas (SAST, segredos, dependências, Docker, etc.) entre em `main` / `master` / `staging` sem revisão — com exceções **auditáveis** para falsos positivos.

---

## Índice

1. [Visão geral](#visão-geral)
2. [O que é analisado](#o-que-é-analisado)
3. [Instalação rápida](#instalação-rápida)
4. [Instalação manual](#instalação-manual)
5. [Como funciona na prática](#como-funciona-na-prática)
6. [Política de bloqueio e exceções](#política-de-bloqueio-e-exceções)
7. [Comandos no Pull Request](#comandos-no-pull-request)
8. [Configuração do repositório](#configuração-do-repositório)
9. [Estrutura de arquivos](#estrutura-de-arquivos)
10. [Atualizar o pipeline](#atualizar-o-pipeline)
11. [Perguntas frequentes](#perguntas-frequentes)
12. [Solução de problemas](#solução-de-problemas)

---

## Visão geral

```mermaid
flowchart LR
  subgraph triggers [Gatilhos]
    PUSH[push em main/master/staging]
    PR[pull request]
    MANUAL[workflow_dispatch]
  end

  subgraph scan [Security Scan]
    S1[Semgrep SAST]
    S2[Gitleaks]
    S3[Trivy]
    S4[Bandit]
    S5[npm audit]
    S6[Hadolint]
    S7[ESLint security]
  end

  subgraph output [Resultado]
    SUM[Summary no Actions]
    COMMENT[Comentário no PR]
    ART[Artifacts JSON]
    ENF[Enforce — falha o job]
  end

  PUSH --> scan
  PR --> scan
  MANUAL --> scan
  scan --> output
```

### Princípios

| Princípio | Descrição |
|-----------|-----------|
| **Bloqueio por padrão** | Achado ativo = job vermelho = merge bloqueado (com branch protection). |
| **Sem bypass silencioso** | Exceções vão para `.github/security-suppressions.yml`, versionado e com CODEOWNER. |
| **Segredos são sagrados** | Gitleaks **não** aceita supressão — remova o segredo do código. |
| **Detecção automática** | Python, TypeScript, npm, Dockerfiles são detectados; scanners irrelevantes são ignorados. |
| **Custo zero** | Ferramentas open source em `ubuntu-latest`, sem serviços pagos. |

---

## O que é analisado

| Scanner | O que faz | Quando roda |
|---------|-----------|-------------|
| **Semgrep** | SAST multi-linguagem (OWASP, CWE, secrets, React, Python, Terraform, Actions…) | Sempre |
| **Gitleaks** | Detecção de segredos e credenciais no histórico e working tree | Sempre |
| **Trivy** | Vulnerabilidades em dependências, misconfigs e secrets no filesystem | Sempre |
| **Bandit** | Análise estática de segurança em Python | Se existir `.py` no repo |
| **npm audit** | Vulnerabilidades HIGH+ em dependências npm | Se existir `package-lock.json` |
| **Hadolint** | Boas práticas e riscos em Dockerfiles | Se existir `Dockerfile` |
| **ESLint security** | Regras de segurança em TypeScript/JavaScript | Se existir `.ts` / `.tsx` |

### Detecção de `package.json`

O pipeline procura `package.json` nestas pastas (na ordem): `.`, `editor`, `frontend`, `web`, `app`, `client`, `packages/ui`.

### Onde ver os resultados

1. **Actions → Security Pipeline → aba Summary** — relatório principal com tabela de achados e botões de ação.
2. **Comentário automático no PR** — mesmo conteúdo, atualizado a cada execução.
3. **Artifacts → `security-reports`** — JSONs brutos para integração ou debug.

---

## Instalação rápida

Na raiz de qualquer repositório git:

```bash
curl -sSL https://raw.githubusercontent.com/pedrotrakto/trakto-security-pipeline/main/install.sh | bash
```

Depois:

```bash
git add .github docs .gitignore
git commit -m "chore: add Security Pipeline"
git push
```

O primeiro push para `main`, `master` ou `staging` (ou um PR) dispara o scan automaticamente.

### Variáveis opcionais do instalador

| Variável | Padrão | Uso |
|----------|--------|-----|
| `CODEOWNER` | `@trakto/repo-admins` | Time/usuário no `.github/CODEOWNERS` |
| `PIPELINE_REPO` | `pedrotrakto/trakto-security-pipeline` | Repo fonte (após migração: `trakto/security-pipeline`) |
| `PIPELINE_REF` | `main` | Branch/tag a instalar |

Exemplo com time customizado:

```bash
CODEOWNER=@trakto/backend-developers curl -sSL .../install.sh | bash
```

---

## Instalação manual

1. Clone este repositório ou copie os arquivos listados em [Estrutura de arquivos](#estrutura-de-arquivos).
2. Cole em `.github/` e `docs/` do repositório alvo.
3. Ajuste `.github/CODEOWNERS` para o time responsável por segurança.
4. Commit e push.

---

## Como funciona na prática

### 1. Gatilhos

O workflow `security.yml` executa em:

- `push` para `main`, `master` ou `staging`
- `pull_request` para essas branches
- disparo manual (**Actions → Security Pipeline → Run workflow**)

### 2. Execução sequencial

Todos os scanners rodam no mesmo job. Cada um usa `continue-on-error: true` para **não interromper** os demais — o relatório final mostra tudo de uma vez.

### 3. Relatório

Scripts Python em `.github/scripts/`:

- `semgrep_report.py` — formata achados do Semgrep com trecho de código
- `security-summary.py` — monta o Markdown do Summary e links de ação
- `security_suppressions.py` — aplica e valida exceções
- `action_links.py` — gera URLs dos botões Ignorar / Linear

### 4. Enforcement (bloqueio)

O último step, **Enforce security policy**, chama:

```bash
python3 .github/scripts/security_suppressions.py enforce
```

Ele:

1. Lê os resultados de cada scanner.
2. Cruza com `.github/security-suppressions.yml`.
3. **Falha o job** se restar achado não suprimido.

> Sem branch protection, o job falha mas o merge ainda pode ser feito manualmente. Configure a proteção de branch (seção abaixo).

---

## Política de bloqueio e exceções

### O que sempre bloqueia

- Qualquer achado **ativo** de Semgrep, Trivy, Bandit, npm audit, Hadolint ou ESLint.
- **Qualquer** achado do Gitleaks — **sem exceção**.

### Falsos positivos (supressão auditável)

Quando um achado é legítimo mas incorreto (falso positivo), registre em `.github/security-suppressions.yml`:

```yaml
suppress:
  - scanner: semgrep
    rule_id: python.lang.security.audit.insecure-transport
    path: src/legacy/client.py
    line: 42
    reason: Cliente legado em rede interna isolada; migração planejada Q3.
    created_by: joao.silva
    created_at: "2026-07-06"
    expires_at: "2026-12-31"   # opcional
```

| Campo | Obrigatório | Notas |
|-------|-------------|-------|
| `scanner` | Sim | `semgrep`, `bandit`, `eslint`, `hadolint`, `trivy`, `npm` |
| `rule_id` | Sim | ID da regra; use `*` para qualquer regra no mesmo arquivo |
| `path` | Sim | Caminho relativo no repositório |
| `line` | Não | Número da linha ou omita para o arquivo inteiro |
| `reason` | Sim | **Mínimo 15 caracteres** — justificativa de negócio |
| `created_by` | Sim | Usuário GitHub que aprovou |
| `created_at` | Sim | Data ISO `YYYY-MM-DD` |
| `expires_at` | Não | Após essa data a supressão deixa de valer |

### Proteção contra bypass

Arquivos sensíveis exigem aprovação de **CODEOWNER** antes do merge:

- `.github/security-suppressions.yml`
- `.github/workflows/security.yml`
- `.github/workflows/security-actions.yml`

Assim, ninguém adiciona exceção ou enfraquece o pipeline sem revisão do time definido no CODEOWNERS.

---

## Comandos no Pull Request

O workflow `security-actions.yml` escuta comentários em PRs que começam com `/security-`.

### `/security-ignore`

Registra uma exceção e reexecuta o scan na branch do PR.

**Formato:**

```text
/security-ignore <scanner> <rule_id> <caminho> <linha> <motivo com pelo menos 15 caracteres>
```

**Atalho:** use o botão **Ignorar** no Summary do Actions ou no comentário do bot — ele monta o comando automaticamente.

**Requisitos:**

- Permissão de **write** no repositório
- Motivo com no mínimo 15 caracteres
- Gitleaks **não** pode ser ignorado

### `/security-linear`

Cria uma issue no Linear vinculada ao PR (requer secrets configurados).

```text
/security-linear
```

### Disparo manual

**Actions → Security Actions → Run workflow** permite:

- `ignore-finding` — supressão manual com formulário
- `create-linear-issue` — issue no Linear
- `show-help` — documentação dos comandos

---

## Configuração do repositório

### 1. Branch protection (recomendado)

Em **Settings → Branches → Branch protection rules**:

| Configuração | Valor |
|--------------|-------|
| Require status checks | ✅ |
| Status check obrigatório | `Security Scan` |
| Require review from Code Owners | ✅ (para mudanças em supressões) |

### 2. Secrets opcionais (Linear)

| Secret | Descrição |
|--------|-----------|
| `LINEAR_API_KEY` | API key do Linear |
| `LINEAR_TEAM_ID` | ID do time no Linear |

**Settings → Secrets and variables → Actions → New repository secret**

### 3. Permissões do workflow

Os workflows já declaram `permissions` mínimas. Em orgs com política restritiva, confirme que **Actions** está habilitado para o repositório.

### 4. GitHub Pages (opcional)

Para hospedar `docs/security-action.html` como hub de ações:

1. **Settings → Pages → Source:** branch `main`, pasta `/docs`
2. URL: `https://<org>.github.io/<repo>/security-action.html`

---

## Estrutura de arquivos

Após a instalação, o repositório alvo contém:

```text
.github/
├── workflows/
│   ├── security.yml              # Scan principal
│   └── security-actions.yml      # Comandos /security-ignore e /security-linear
├── scripts/
│   ├── semgrep_report.py
│   ├── security-summary.py
│   ├── security_suppressions.py
│   └── action_links.py
├── eslint.security.config.cjs    # Regras ESLint de segurança
├── eslint-tools/
│   └── package.json              # Dependências ESLint (instaladas no CI)
├── security-suppressions.yml     # Exceções aprovadas (começa vazio)
├── CODEOWNERS                    # Protege arquivos críticos
└── dependabot.yml                # Atualiza GitHub Actions semanalmente
docs/
├── security-action.html          # Hub visual (opcional, Pages)
└── .nojekyll
```

Este repositório é a **fonte oficial** do pipeline. Os demais repos recebem uma cópia via `install.sh`.

### Publicar na organização `trakto`

A org Trakto restringe criação de repositórios a administradores (`members_can_create_repositories: false`).  
Enquanto `trakto/security-pipeline` não existir, use este repo (`pedrotrakto/trakto-security-pipeline`).

**Um admin da org** pode publicar assim:

```bash
gh repo create trakto/security-pipeline \
  --private \
  --description "Pipeline de segurança padronizado (GitHub Actions)"

git clone https://github.com/pedrotrakto/trakto-security-pipeline.git
cd trakto-security-pipeline
git remote add trakto https://github.com/trakto/security-pipeline.git
git push trakto main
```

Depois, atualize o `install.sh` para apontar para `trakto/security-pipeline` e arquive o repo espelho em `pedrotrakto`.

---

## Atualizar o pipeline

Para atualizar um repositório que já tem o pipeline:

```bash
curl -sSL https://raw.githubusercontent.com/pedrotrakto/trakto-security-pipeline/main/install.sh | bash
git diff .github
git commit -am "chore: update Security Pipeline"
git push
```

> O instalador **sobrescreve** workflows e scripts, mas **preserva** `security-suppressions.yml` e `CODEOWNERS` existentes.

Mudanças neste repositório central devem seguir PR com revisão de `@trakto/repo-admins`.

---

## Perguntas frequentes

### O pipeline roda em forks?

Sim, em PRs de fork o scan executa no contexto do PR. Comentários `/security-*` exigem permissões no repo base.

### E se não tiver Python / npm / Docker?

Scanners ausentes são ignorados automaticamente. O job não falha por “nada para analisar”.

### Posso rodar só em `main`?

Edite `on.push.branches` e `on.pull_request.branches` em `.github/workflows/security.yml` após instalar.

### npm audit falha com ENOLOCK?

O pipeline exige `package-lock.json`. Sem lockfile, npm audit é **pulado** com aviso — não bloqueia por isso.

### Quem pode ignorar achados?

Colaboradores com permissão **write**, **maintain** ou **admin**. A supressão ainda precisa de aprovação de CODEOWNER no PR.

### Gitleaks encontrou algo em `.env` — e agora?

1. **Rotacione** a credencial exposta.
2. Remova o arquivo do histórico se necessário (`git filter-repo` / BFG).
3. Adicione `.env` ao `.gitignore`.
4. **Não** use supressão — Gitleaks nunca é ignorado.

### O Semgrep retorna 0 achados — está quebrado?

Verifique a aba **Summary**, não só os logs. O step de formatação gera o relatório detalhado separadamente.

---

## Solução de problemas

| Sintoma | Causa provável | Ação |
|---------|----------------|------|
| Job verde mas achados no log | Supressão ativa ou scanner com `continue-on-error` | Veja Summary → step **Enforce** |
| Botões Ignorar não aparecem | Olhando aba **Logs** em vez de **Summary** | Abra a aba Summary do workflow |
| ESLint module not found | `node_modules` do eslint-tools | Rerun; o CI instala em `.github/eslint-tools/` |
| `/security-ignore` não commita | Sem permissão write ou motivo curto | Motivo ≥ 15 chars; peça a um maintainer |
| Merge passa com job vermelho | Branch protection ausente | Ative required check `Security Scan` |
| Linear não cria issue | Secrets ausentes | Configure `LINEAR_API_KEY` e `LINEAR_TEAM_ID` |

Para suporte interno, abra uma issue neste repositório ou contate `@trakto/repo-admins`.

---

## Licença e manutenção

Mantido pelo time de plataforma/segurança da Trakto.  
Contribuições via PR neste repositório; alterações nos workflows de produção exigem revisão de CODEOWNER.
