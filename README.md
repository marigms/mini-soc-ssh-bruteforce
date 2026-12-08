# Mini SOC: Detector de Força Bruta em Logs SSH

Projeto de cibersegurança defensiva em Python que analisa logs de autenticação SSH, detecta tentativas de **força bruta** e gera alertas com severidade, mapeados na técnica **MITRE ATT&CK T1110 (Brute Force)**.

> Projeto educacional. Use somente em logs e máquinas que você tem autorização para analisar.

## Objetivo

Simular o trabalho básico de um analista de SOC: ler eventos, identificar um padrão suspeito, priorizar o alerta e documentar o caso.

## O que o projeto faz

- **Gera um log fictício e reproduzível** (seed fixa) com tráfego normal e um ataque simulado.
- **Lê o log** com expressões regulares e agrupa as falhas de login por IP.
- **Gera alerta** quando um IP atinge o limite de falhas (padrão: 5).
- **Eleva a severidade para CRÍTICA** quando o mesmo IP consegue um login com sucesso depois das falhas, sinal de possível comprometimento.
- **Exporta um relatório** em `alertas.csv`.

## Tecnologias

Python 3 (bibliotecas padrão: `re`, `csv`, `collections`, `datetime`, `random`) e logs no formato do `auth.log` do Linux.

## Como executar

```bash
# 1. Gerar um log de exemplo com dados fictícios
python detect_bruteforce.py --gerar

# 2. Analisar o log
python detect_bruteforce.py sample_auth.log

# 3. (Opcional) Analisar o log de uma VM Linux sua
python detect_bruteforce.py /var/log/auth.log
```

## Exemplo de saída

```text
[CRITICA] 203.0.113.45: 8 falhas, 6 usuários testados, login com sucesso depois: SIM
Relatório salvo em alertas.csv
```

Conteúdo do `alertas.csv`:

| ip | tentativas | usuarios_testados | login_com_sucesso_depois | severidade | mitre |
|---|---|---|---|---|---|
| 203.0.113.45 | 8 | admin;oracle;root;test;ubuntu;user | SIM | CRITICA | T1110 - Brute Force |

<!-- Adicione aqui um print do terminal com o resultado: ![resultado](docs/resultado.png) -->

## Como a detecção funciona

1. Cada linha com `Failed password` é capturada e associada ao IP de origem.
2. Cada linha com `Accepted password` também é registrada.
3. Se um IP tem **5 ou mais falhas**, gera alerta. Se esse IP também aparece com login aceito, a severidade sobe.

O limite pode ser ajustado na constante `LIMITE_FALHAS`.

## Mapeamento MITRE ATT&CK

| Tática | Técnica | ID |
|---|---|---|
| Credential Access | Brute Force | T1110 |

## Como mitigar este tipo de ataque

- Preferir **autenticação por chave SSH** e desativar login por senha.
- Ativar **MFA** em acessos remotos.
- Limitar tentativas e bloquear IPs automaticamente (por exemplo, com Fail2Ban).
- Restringir o acesso SSH por IP ou VPN.
- Monitorar e alertar de forma centralizada (SIEM).

## Limitações

- Analisa apenas o formato `auth.log` com autenticação por senha.
- Não considera janela de tempo (conta todas as falhas do arquivo).
- Não bloqueia nem responde ao ataque, apenas detecta e reporta.

## Próximos passos

- [ ] Detecção por janela de tempo (ex.: 5 falhas em 2 minutos)
- [ ] Gráfico de tentativas por IP
- [ ] Integração com um SIEM (Wazuh ou ELK) para comparar alertas
- [ ] Suporte a outros tipos de log

## O que aprendi

<!-- Preencha com suas palavras, 3 a 5 linhas. Exemplo de ponto de partida: o que é uma expressão regular, por que o login aceito depois das falhas é mais grave, e por que dados sintéticos com seed fixa tornam o teste reproduzível. -->

## Autora

**[Seu nome]** | Estudante de Ciência da Computação | Cibersegurança e Cloud
[LinkedIn](https://www.linkedin.com/in/seu-perfil) · [GitHub](https://github.com/seu-usuario)
