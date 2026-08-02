"""
CyberScan - Módulo de Scanner de Vulnerabilidades
Ferramenta educacional para análise de segurança web.
"""

import socket
import ssl
import urllib.request
import urllib.error
import json
import re
from urllib.parse import urlparse, urljoin
from datetime import datetime
import certifi

class VulnerabilityScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.parsed = urlparse(target_url)
        self.domain = self.parsed.netloc or self.parsed.path
        self.scheme = self.parsed.scheme or "https"
        self.base_url = f"{self.scheme}://{self.domain}"
        self.results = []
        self.headers = {}
        self.cookies = []
        self.status_code = 0
        self.waf_detected = False
        self.server_info = ""

    def _make_request(self, path="", timeout=10, follow_redirects=True):
        """Faz uma requisição HTTP e retorna resposta."""
        url = urljoin(self.base_url, path) if path else self.base_url
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "CyberScan-Educational/1.0 (Security Research)",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.5",
                    "Accept-Encoding": "identity",
                    "Connection": "keep-alive",
                }
            )

            # Desabilitar verificação SSL para testes (em produção, use verify=True)
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            response = urllib.request.urlopen(req, timeout=timeout, context=context)

            return {
                "status": response.getcode(),
                "headers": dict(response.headers),
                "url": response.geturl(),
                "body": response.read(5000).decode("utf-8", errors="ignore"),
            }
        except urllib.error.HTTPError as e:
            return {
                "status": e.code,
                "headers": dict(e.headers) if e.headers else {},
                "url": url,
                "body": e.read(2000).decode("utf-8", errors="ignore") if e.fp else "",
            }
        except Exception as e:
            return {"status": 0, "headers": {}, "url": url, "body": "", "error": str(e)}

    def _add_result(self, severity, title, description, details="", cvss_score=None):
        """Adiciona um resultado ao relatório."""
        self.results.append({
            "severity": severity,  # "grave", "medio", "seguro"
            "title": title,
            "description": description,
            "details": details,
            "cvss_score": cvss_score,
            "timestamp": datetime.now().isoformat(),
        })

    def scan_headers(self):
        """Verifica headers de segurança."""
        resp = self._make_request()
        self.headers = resp.get("headers", {})
        self.status_code = resp.get("status", 0)

        security_headers = {
            "strict-transport-security": ("HSTS", "Protege contra downgrade attacks (HTTP -> HTTPS)"),
            "content-security-policy": ("CSP", "Previne XSS e injeção de conteúdo malicioso"),
            "x-frame-options": ("X-Frame-Options", "Previne clickjacking"),
            "x-content-type-options": ("X-Content-Type-Options", "Previne MIME-sniffing"),
            "referrer-policy": ("Referrer-Policy", "Controla vazamento de informação via referrer"),
            "permissions-policy": ("Permissions-Policy", "Restringe recursos do navegador"),
            "x-xss-protection": ("X-XSS-Protection", "Proteção extra contra XSS (legado)"),
        }

        missing = []
        present = []

        for header, (name, desc) in security_headers.items():
            if header in {k.lower(): v for k, v in self.headers.items()}:
                present.append(name)
            else:
                missing.append((name, desc))

        if missing:
            details = "\n".join([f"• {name}: {desc}" for name, desc in missing])
            self._add_result(
                "medio",
                "Headers de Segurança Ausentes",
                f"{len(missing)} de {len(security_headers)} headers de segurança não encontrados",
                details,
                cvss_score=4.3
            )
        else:
            self._add_result(
                "seguro",
                "Headers de Segurança Completos",
                "Todos os headers de segurança principais estão presentes",
                "\n".join([f"• {h}" for h in present])
            )

    def scan_ssl_tls(self):
        """Verifica configuração SSL/TLS."""
        try:
            context = ssl.create_default_context(cafile=certifi.where())
            with socket.create_connection((self.domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

                    # Verificar validade do certificado
                    not_after = cert.get("notAfter")
                    not_before = cert.get("notBefore")

                    # Verificar versão TLS
                    weak_versions = ["TLSv1", "TLSv1.1", "SSLv2", "SSLv3"]
                    if version in weak_versions:
                        self._add_result(
                            "grave",
                            "Protocolo TLS Obsoleto",
                            f"O site suporta {version}, que é vulnerável a ataques conhecidos",
                            f"Versão detectada: {version}\nCipher: {cipher[0] if cipher else 'N/A'}\n"
                            f"Recomendação: Desativar TLS 1.0/1.1 e usar apenas TLS 1.2+",
                            cvss_score=7.5
                        )
                    else:
                        self._add_result(
                            "seguro",
                            "TLS Moderno Configurado",
                            f"Usando {version} com cipher seguro",
                            f"Versão: {version}\nCipher: {cipher[0] if cipher else 'N/A'}"
                        )

                    # Verificar certificado
                    if not cert:
                        self._add_result(
                            "grave",
                            "Certificado SSL Inválido",
                            "Não foi possível validar o certificado do servidor",
                            cvss_score=7.4
                        )
                    else:
                        self._add_result(
                            "seguro",
                            "Certificado SSL Válido",
                            "O certificado foi validado com sucesso",
                            f"Emitido para: {cert.get('subject', 'N/A')}\n"
                            f"Emissor: {cert.get('issuer', 'N/A')}"
                        )

        except Exception as e:
            self._add_result(
                "medio",
                "Erro na Verificação SSL",
                f"Não foi possível completar a análise SSL: {str(e)[:100]}",
                cvss_score=5.0
            )

    def scan_exposed_files(self):
        """Procura arquivos e diretórios sensíveis expostos."""
        sensitive_paths = [
            (".env", "Arquivo de variáveis de ambiente"),
            (".git/config", "Repositório Git exposto"),
            (".git/HEAD", "Repositório Git exposto"),
            ("backup.zip", "Backup exposto"),
            ("backup.sql", "Backup de banco de dados"),
            ("wp-config.php", "Configuração WordPress"),
            ("config.php", "Arquivo de configuração PHP"),
            (".htaccess", "Configuração Apache"),
            ("phpinfo.php", "Informações do PHP"),
            ("admin/", "Painel administrativo"),
            ("administrator/", "Painel administrativo"),
            ("wp-admin/", "Painel WordPress"),
            ("api/", "Endpoint de API"),
            ("swagger.json", "Documentação API Swagger"),
            ("api-docs/", "Documentação API"),
            (".DS_Store", "Arquivo macOS com metadados"),
            ("docker-compose.yml", "Configuração Docker"),
            ("Dockerfile", "Configuração Docker"),
            (".env.local", "Variáveis de ambiente local"),
            (".env.production", "Variáveis de ambiente de produção"),
        ]

        found = []
        checked = 0

        for path, desc in sensitive_paths:
            resp = self._make_request(path, timeout=5)
            checked += 1

            status = resp.get("status", 0)
            body = resp.get("body", "")

            # Se retornou 200 e o corpo não é uma página de erro comum
            if status == 200 and len(body) > 10:
                # Verificar se não é uma página de erro customizada
                error_indicators = ["404", "not found", "error", "página não encontrada"]
                is_error_page = any(ind in body.lower() for ind in error_indicators[:2])

                if not is_error_page:
                    found.append((path, desc, status))

        if found:
            details = "\n".join([f"• {path} ({desc}) - Status {status}" for path, desc, status in found])

            # Classificar severidade baseado no que foi encontrado
            critical_paths = [".env", "wp-config.php", "config.php", "backup.sql", "backup.zip"]
            has_critical = any(p in [f[0] for f in found] for p in critical_paths)

            severity = "grave" if has_critical else "medio"
            cvss = 7.8 if has_critical else 5.3

            self._add_result(
                severity,
                "Arquivos Sensíveis Expostos",
                f"{len(found)} arquivo(s)/diretório(s) sensível(eis) encontrado(s)",
                details,
                cvss_score=cvss
            )
        else:
            self._add_result(
                "seguro",
                "Arquivos Sensíveis Protegidos",
                f"Nenhum arquivo sensível encontrado entre {len(sensitive_paths)} testados",
                f"Verificados: {checked} paths"
            )

    def scan_server_info(self):
        """Verifica se o servidor revela informações."""
        resp = self._make_request()
        headers = resp.get("headers", {})

        info_headers = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]
        exposed = []

        for h in info_headers:
            val = headers.get(h) or headers.get(h.lower())
            if val:
                exposed.append(f"• {h}: {val}")

        if exposed:
            self._add_result(
                "medio",
                "Informações do Servidor Expostas",
                "O servidor revela detalhes sobre tecnologias utilizadas",
                "\n".join(exposed) + "\n\n"
                "Essas informações ajudam atacantes a encontrar CVEs específicos.",
                cvss_score=5.3
            )
        else:
            self._add_result(
                "seguro",
                "Informações do Servidor Ocultas",
                "Headers que revelam tecnologia foram removidos ou ofuscados"
            )

    def scan_cookies(self):
        """Verifica segurança dos cookies."""
        resp = self._make_request()
        headers = resp.get("headers", {})

        set_cookie = headers.get("Set-Cookie") or headers.get("set-cookie")
        if not set_cookie:
            self._add_result(
                "seguro",
                "Sem Cookies na Requisição Inicial",
                "Nenhum cookie foi definido na página principal"
            )
            return

        cookies = set_cookie if isinstance(set_cookie, list) else [set_cookie]
        issues = []
        safe_flags = []

        for cookie in cookies:
            cookie_str = cookie
            has_httponly = "HttpOnly" in cookie_str
            has_secure = "Secure" in cookie_str
            has_samesite = "SameSite" in cookie_str

            if not has_httponly:
                issues.append("Falta flag HttpOnly (vulnerável a XSS via document.cookie)")
            else:
                safe_flags.append("HttpOnly")

            if not has_secure:
                issues.append("Falta flag Secure (cookie pode ser transmitido via HTTP)")
            else:
                safe_flags.append("Secure")

            if not has_samesite:
                issues.append("Falta flag SameSite (vulnerável a CSRF)")
            else:
                safe_flags.append("SameSite")

        if issues:
            self._add_result(
                "medio",
                "Cookies Sem Flags de Segurança",
                f"{len(issues)} problema(s) encontrado(s) nos cookies",
                "\n".join([f"• {issue}" for issue in issues]),
                cvss_score=5.9
            )
        else:
            self._add_result(
                "seguro",
                "Cookies Configurados com Segurança",
                "Todos os cookies possuem flags HttpOnly, Secure e SameSite",
                f"Flags ativas: {', '.join(safe_flags)}"
            )

    def scan_waf(self):
        """Detecta presença de WAF/bot protection."""
        resp = self._make_request()
        headers = resp.get("headers", {})
        body = resp.get("body", "")
        status = resp.get("status", 0)

        waf_indicators = {
            "cloudflare": ["cloudflare", "cf-ray"],
            "akamai": ["akamai", "akamaighost"],
            "aws waf": ["awselb", "awsalb"],
            "sucuri": ["sucuri", "x-sucuri"],
            "incapsula": ["incap_ses", "visid_incap"],
            "f5 big-ip": ["bigip", "f5"],
            "modsecurity": ["mod_security"],
        }

        detected_wafs = []
        all_headers_str = " ".join([f"{k}:{v}" for k, v in headers.items()]).lower()
        body_lower = body.lower()

        for waf_name, indicators in waf_indicators.items():
            for ind in indicators:
                if ind in all_headers_str or ind in body_lower:
                    detected_wafs.append(waf_name.title())
                    break

        # Verificar status codes típicos de WAF
        if status in [403, 406, 429, 503]:
            detected_wafs.append("Possível proteção ativa (status " + str(status) + ")")

        if detected_wafs:
            self.waf_detected = True
            self._add_result(
                "seguro",
                "Proteção WAF/Bot Detectada",
                f"O site possui proteção contra scanners: {', '.join(set(detected_wafs))}",
                "A presença de WAF dificulta ataques automatizados e força brute-force."
            )
        else:
            self._add_result(
                "medio",
                "Sem WAF Detectado",
                "Nenhum Web Application Firewall foi identificado",
                "Sem WAF, o site é mais vulnerável a ataques automatizados como SQLi e XSS.",
                cvss_score=4.3
            )

    def scan_ports(self):
        """Scan leve de portas comuns."""
        common_ports = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            6379: "Redis",
            8080: "HTTP Alt",
            8443: "HTTPS Alt",
        }

        open_ports = []

        for port, service in common_ports.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((self.domain, port))
                if result == 0:
                    open_ports.append((port, service))
                sock.close()
            except:
                pass

        # Portas perigosas expostas
        dangerous = [21, 23, 25, 3306, 3389, 5432, 6379]
        dangerous_open = [p for p in open_ports if p[0] in dangerous]

        if dangerous_open:
            details = "\n".join([f"• Porta {port} ({service}) - ABERTA" for port, service in dangerous_open])
            self._add_result(
                "grave",
                "Portas Perigosas Expostas",
                f"{len(dangerous_open)} porta(s) sensível(eis) aberta(s) ao público",
                details + "\n\nEssas portas não devem estar acessíveis publicamente.",
                cvss_score=7.5
            )
        elif len(open_ports) > 5:
            details = "\n".join([f"• Porta {port} ({service})" for port, service in open_ports])
            self._add_result(
                "medio",
                "Muitas Portas Abertas",
                f"{len(open_ports)} portas detectadas como abertas",
                details + "\n\nReduza a superfície de ataque fechando portas desnecessárias."
            )
        else:
            details = "\n".join([f"• Porta {port} ({service})" for port, service in open_ports]) if open_ports else "Nenhuma porta adicional detectada"
            self._add_result(
                "seguro",
                "Superfície de Ataque Reduzida",
                "Poucas ou nenhuma porta sensível exposta publicamente",
                details
            )

    def scan_robots_sitemap(self):
        """Verifica robots.txt e sitemap."""
        robots = self._make_request("robots.txt", timeout=5)
        sitemap = self._make_request("sitemap.xml", timeout=5)

        findings = []

        if robots.get("status") == 200:
            body = robots.get("body", "")
            # Procurar por diretórios sensíveis no robots.txt
            sensitive = re.findall(r"Disallow:\s*(.+)", body, re.IGNORECASE)
            if sensitive:
                dirs = [d.strip() for d in sensitive[:10]]
                findings.append(f"robots.txt revela {len(sensitive)} diretórios: {', '.join(dirs)}")

        if sitemap.get("status") == 200:
            findings.append("sitemap.xml acessível — pode revelar estrutura completa do site")

        if findings:
            self._add_result(
                "medio",
                "Informações de Mapeamento Expostas",
                "robots.txt e/ou sitemap.xml revelam estrutura interna",
                "\n".join([f"• {f}" for f in findings]),
                cvss_score=4.3
            )
        else:
            self._add_result(
                "seguro",
                "Mapeamento do Site Protegido",
                "robots.txt e sitemap.xml não revelam informações sensíveis"
            )

    def scan_clickjacking(self):
        """Verifica proteção contra clickjacking."""
        headers = {k.lower(): v for k, v in self.headers.items()}

        has_xframe = "x-frame-options" in headers
        has_csp = "content-security-policy" in headers and "frame-ancestors" in headers.get("content-security-policy", "").lower()

        if has_xframe or has_csp:
            methods = []
            if has_xframe:
                methods.append(f"X-Frame-Options: {headers.get('x-frame-options')}")
            if has_csp:
                methods.append("CSP frame-ancestors")

            self._add_result(
                "seguro",
                "Proteção contra Clickjacking",
                "O site possui defesas contra embed em iframes maliciosos",
                "\n".join([f"• {m}" for m in methods])
            )
        else:
            self._add_result(
                "medio",
                "Vulnerável a Clickjacking",
                "Sem X-Frame-Options ou CSP frame-ancestors",
                "Atacantes podem embeddar o site em um iframe invisível e enganar usuários a clicar em elementos maliciosos.",
                cvss_score=5.3
            )

    def run_full_scan(self):
        """Executa scan completo."""
        self.scan_headers()
        self.scan_ssl_tls()
        self.scan_exposed_files()
        self.scan_server_info()
        self.scan_cookies()
        self.scan_waf()
        self.scan_ports()
        self.scan_robots_sitemap()
        self.scan_clickjacking()

        # Ordenar: grave primeiro, depois medio, depois seguro
        severity_order = {"grave": 0, "medio": 1, "seguro": 2}
        self.results.sort(key=lambda x: severity_order.get(x["severity"], 3))

        return {
            "target": self.target_url,
            "domain": self.domain,
            "scan_date": datetime.now().isoformat(),
            "total_checks": len(self.results),
            "summary": {
                "grave": len([r for r in self.results if r["severity"] == "grave"]),
                "medio": len([r for r in self.results if r["severity"] == "medio"]),
                "seguro": len([r for r in self.results if r["severity"] == "seguro"]),
            },
            "results": self.results,
        }
