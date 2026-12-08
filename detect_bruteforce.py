"""
Mini SOC: detector de força bruta em logs SSH (auth.log).

Uso:
    python detect_bruteforce.py --gerar               # cria sample_auth.log (dados fictícios)
    python detect_bruteforce.py sample_auth.log       # analisa um log
    python detect_bruteforce.py /var/log/auth.log     # analisa o log da sua VM

Técnica MITRE ATT&CK relacionada: T1110 (Brute Force).
"""
import csv
import random
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

LIMITE_FALHAS = 5  # a partir de quantas falhas de um mesmo IP gera alerta

PADRAO_FALHA = re.compile(
    r"^(\w{3}\s+\d+\s[\d:]+).*Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)
PADRAO_SUCESSO = re.compile(
    r"^(\w{3}\s+\d+\s[\d:]+).*Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)


def gerar_log_exemplo(caminho="sample_auth.log", seed=42):
    """Gera um log fictício e reproduzível (seed fixa) com um ataque simulado."""
    random.seed(seed)
    agora = datetime(2026, 12, 8, 10, 0, 0)
    linhas = []

    # Tráfego normal
    for _ in range(15):
        agora += timedelta(seconds=random.randint(20, 120))
        ip = f"192.168.1.{random.randint(10, 30)}"
        linhas.append(
            f"{agora:%b %d %H:%M:%S} srv sshd[1001]: Accepted password for ana from {ip} port 50022 ssh2"
        )

    # Ataque simulado: muitas falhas de um IP e, no final, um acesso com sucesso
    atacante = "203.0.113.45"
    for usuario in ["root", "admin", "test", "oracle", "ubuntu", "root", "admin", "user"]:
        agora += timedelta(seconds=random.randint(1, 4))
        linhas.append(
            f"{agora:%b %d %H:%M:%S} srv sshd[2002]: Failed password for invalid user {usuario} "
            f"from {atacante} port 40022 ssh2"
        )
    agora += timedelta(seconds=3)
    linhas.append(
        f"{agora:%b %d %H:%M:%S} srv sshd[2002]: Accepted password for admin from {atacante} port 40022 ssh2"
    )

    with open(caminho, "w") as f:
        f.write("\n".join(linhas) + "\n")
    print(f"Log de exemplo criado: {caminho}")


def analisar(caminho):
    falhas = defaultdict(list)
    sucessos = defaultdict(list)
    with open(caminho, errors="ignore") as f:
        for linha in f:
            m = PADRAO_FALHA.search(linha)
            if m:
                falhas[m.group(3)].append((m.group(1), m.group(2)))
                continue
            m = PADRAO_SUCESSO.search(linha)
            if m:
                sucessos[m.group(3)].append(m.group(1))
    return falhas, sucessos


def gerar_relatorio(falhas, sucessos, saida="alertas.csv"):
    alertas = []
    for ip, eventos in falhas.items():
        if len(eventos) < LIMITE_FALHAS:
            continue
        usuarios = sorted({u for _, u in eventos})
        comprometido = ip in sucessos
        severidade = "CRITICA" if comprometido else "ALTA"
        alertas.append(
            {
                "ip": ip,
                "tentativas": len(eventos),
                "primeira": eventos[0][0],
                "ultima": eventos[-1][0],
                "usuarios_testados": ";".join(usuarios),
                "login_com_sucesso_depois": "SIM" if comprometido else "NAO",
                "severidade": severidade,
                "mitre": "T1110 - Brute Force",
            }
        )

    if not alertas:
        print("Nenhum comportamento suspeito encontrado.")
        return

    with open(saida, "w", newline="") as f:
        escritor = csv.DictWriter(f, fieldnames=alertas[0].keys())
        escritor.writeheader()
        escritor.writerows(alertas)

    for a in alertas:
        print(
            f"[{a['severidade']}] {a['ip']}: {a['tentativas']} falhas, "
            f"{len(a['usuarios_testados'].split(';'))} usuários testados, "
            f"login com sucesso depois: {a['login_com_sucesso_depois']}"
        )
    print(f"Relatório salvo em {saida}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
    elif sys.argv[1] == "--gerar":
        gerar_log_exemplo()
    else:
        falhas, sucessos = analisar(sys.argv[1])
        gerar_relatorio(falhas, sucessos)
