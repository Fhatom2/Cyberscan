# 🔒 CyberScan

Scanner de vulnerabilidades web educacional. Interface roxa/azul minimalista com análise real de segurança.

## ⚠️ Aviso Legal

**ESTA FERRAMENTA É APENAS PARA FINS EDUCACIONAIS.**

- Só escaneie sites que você **possui** ou tem **autorização explícita** para testar
- O uso indevido pode violar leis como LGPD, CFAA e outras
- O autor não se responsabiliza pelo uso indevido desta ferramenta

## 🚀 Como rodar

### 1. Instalar dependências

```bash
pip install -r requirements.txt
```

### 2. Iniciar o servidor

```bash
python main.py
```

O servidor iniciará em `http://localhost:8000`

### 3. Acessar no navegador

Abra `http://localhost:8000` e aceite os termos de uso para começar.

## 🔍 O que ele escaneia (de verdade)

| Check | Descrição |
|-------|-----------|
| **Headers de Segurança** | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| **SSL/TLS** | Versão do protocolo, cipher suite, validade do certificado |
| **Arquivos Expostos** | .env, .git/, backup.zip, wp-config.php, phpinfo.php, etc. |
| **Informações do Servidor** | Headers que revelam tecnologia (Server, X-Powered-By) |
| **Cookies** | Flags HttpOnly, Secure, SameSite |
| **WAF/Bot Protection** | Cloudflare, Akamai, AWS WAF, Sucuri, etc. |
| **Portas Comuns** | FTP, SSH, Telnet, MySQL, Redis, RDP, etc. |
| **Mapeamento** | robots.txt e sitemap.xml |
| **Clickjacking** | X-Frame-Options e CSP frame-ancestors |

## 📊 Classificação

- 🔴 **Grave** — Vulnerabilidades que permitem acesso não autorizado, vazamento de dados ou comprometimento do sistema
- 🟡 **Médio** — Problemas que aumentam a superfície de ataque ou facilitam exploração
- 🟢 **Seguro** — Configurações corretas e boas práticas implementadas

## 🛠️ Tecnologias

- **Backend:** Python + FastAPI
- **Frontend:** HTML5, CSS3, JavaScript vanilla
- **Scanner:** urllib, ssl, socket (bibliotecas nativas do Python)

## 📁 Estrutura

```
cyberscan/
├── main.py              # Servidor FastAPI
├── scanner.py           # Motor de scanning
├── requirements.txt     # Dependências
└── static/
    └── index.html       # Frontend
```

## ⚡ Limitações

- O scanner faz apenas análise **passiva** (não explora vulnerabilidades)
- Sites com proteção agressiva (Cloudflare em modo strict) podem bloquear requisições
- Scan de portas é básico (timeout de 2s por porta)
- Não realiza testes de SQL Injection, XSS ou outras injeções ativas
