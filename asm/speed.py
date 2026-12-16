"""Perfis de velocidade — pacote de política **nomeado** (como `nmap -T`).

Um perfil define taxa global, **taxa por host**, concorrência, retries, timeout por requisição
e orçamento de etapa. `normal` é `{}` (usa os defaults do `config.py`), então mudar de perfil é
uma decisão explícita e visível.

Os nomes dos perfis são **valores de configuração em inglês** (decisão de publicação:
o projeto é público, e valor de config lido por usuário internacional não é em pt-BR).

Duas regras fazem isto ser medição, e não preferência:

1. **o perfil é gravado na rodada** (`speed_profile`) e entra na identidade da medição — o
   audit só compara histórico de perfil igual. Comparar `gentle` com `aggressive` produziria
   "queda de rendimento" que é só perfil;
2. **`long` troca orçamento por relógio por orçamento por trabalho**: taxas baixas e
   orçamentos grandes, para "rodar a noite inteira" terminar o percurso em vez de cortá-lo.

O que protege de bloquear a nós mesmos é a taxa **por host** (`*_host_rate_limit`, `-hrl` no
katana): o risco escala com requisições por host, não com o total. Taxa global alta com poucos
hosts é o cenário que já degradou nossa própria medição nesta sessão.
"""

from __future__ import annotations

from typing import Any

PROFILES: dict[str, dict[str, Any]] = {
    # `normal` = defaults do config.py; o perfil não opina
    "normal": {},
    # baixo impacto: para alvo sensível, WAF agressivo ou horário comercial
    "gentle": {
        "http_threads": 8,
        "http_rate_limit": 20,
        "http_retries": 3,
        "http_timeout_s": 15,
        "tls_threads": 15,
        "tls_retry": 5,
        "nmap_sweep_min_parallelism": 10,
        "nmap_sweep_max_retries": 5,
        "endpoint_rate_limit": 5,
        "endpoint_concurrency": 3,
        "endpoint_retry": 3,
        "endpoint_host_rate_limit": 1,
        "endpoint_http_threads": 4,
        "endpoint_http_rate_limit": 10,
        "endpoint_http_retries": 3,
        "endpoint_http_timeout_s": 15,
        "published_rate_limit": 5,
        "published_threads": 4,
        "published_retries": 3,
        "whatweb_threads": 4,
        "nuclei_rate_limit": 10,
        "nuclei_concurrency": 5,
        "nuclei_retries": 2,
    },
    # rápido, para alvo grande e tolerante — NÃO é "insane": ainda limita por host
    "aggressive": {
        "http_threads": 50,
        "http_rate_limit": 150,
        "http_retries": 1,
        "http_timeout_s": 8,
        "tls_threads": 60,
        "tls_retry": 2,
        "nmap_sweep_timing": "-T4",
        "nmap_sweep_min_parallelism": 100,
        "endpoint_rate_limit": 40,
        "endpoint_concurrency": 15,
        "endpoint_retry": 1,
        "endpoint_host_rate_limit": 5,
        "endpoint_http_threads": 20,
        "endpoint_http_rate_limit": 60,
        "endpoint_http_retries": 1,
        "endpoint_http_timeout_s": 8,
        "published_rate_limit": 60,
        "published_threads": 20,
        "published_retries": 1,
        "whatweb_threads": 20,
        "nuclei_rate_limit": 100,
        "nuclei_concurrency": 25,
        "nuclei_retries": 1,
    },
    # rodada longa: taxas de `gentle`, orçamento por TRABALHO (não corta no meio)
    "long": {
        "http_threads": 8,
        "http_rate_limit": 20,
        "http_retries": 3,
        "http_timeout_s": 15,
        "tls_threads": 15,
        "tls_retry": 5,
        "endpoint_rate_limit": 5,
        "endpoint_concurrency": 3,
        "endpoint_retry": 3,
        "endpoint_host_rate_limit": 1,
        "endpoint_http_threads": 4,
        "endpoint_http_rate_limit": 10,
        "endpoint_http_retries": 3,
        "endpoint_http_timeout_s": 15,
        "published_rate_limit": 5,
        "published_threads": 4,
        "published_retries": 3,
        "whatweb_threads": 4,
        "nuclei_rate_limit": 10,
        "nuclei_concurrency": 5,
        "nuclei_retries": 2,
        # Sem teto de alvos; a etapa pode ser parcial ao alcançar o prazo.
        "nuclei_max_targets": 0,
        # 12 h por etapa: proteção, não garantia de conclusão.
        "tool_timeout_s": 43200,
        "endpoint_step_timeout_s": 43200,
        "published_step_timeout_s": 43200,
        "endpoint_http_step_timeout_s": 43200,
        "nuclei_step_timeout_s": 43200,
        "tls_step_timeout_s": 43200,
        "nmap_timeout_s": 43200,
    },
}

DEFAULT_PROFILE = "normal"


def profile_names() -> tuple[str, ...]:
    return tuple(PROFILES)


def profile_values(name: str) -> dict[str, Any]:
    return dict(PROFILES.get((name or "").strip().lower(), {}))
