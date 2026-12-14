# PulseWatch

**Monitoramento de uptime e latência para APIs e sites — em Python puro, com zero dependências de runtime.**

O PulseWatch verifica seus endpoints HTTP e serviços TCP em intervalos configuráveis, guarda cada resultado em SQLite, abre incidentes após falhas consecutivas, envia alertas por webhook e gera relatórios de SLA e um dashboard HTML estático. Sem conta em nuvem, sem agente pesado, sem pacotes de terceiros — só a biblioteca padrão do Python.

[English version](README.md)

![PulseWatch em ação: o demo abre e resolve um incidente, e a CLI mostra um incidente aberto e seu relatório de SLA](docs/demo-output.png)

*Saída real, capturada de `python examples/demo.py` e da CLI `pulsewatch` — sem mockups.*

## Recursos

- **Checks HTTP** — validação de status, busca de texto no corpo da resposta, headers customizados e latência em milissegundos
- **Checks TCP** — alcançabilidade host:porta para bancos de dados, DNS, e-mail e serviços próprios
- **Visibilidade TLS** — dias restantes até o certificado HTTPS expirar, registrados a cada check
- **Ciclo de vida de incidentes** — o incidente só abre após *N* falhas consecutivas (limite por alvo) e fecha sozinho na recuperação; oscilações não geram spam
- **Alertas por webhook** — JSON genérico (Slack/Discord/ntfy/endpoint próprio) com cooldown configurável, além de alertas no console
- **Relatórios de SLA** — uptime %, latência média / p50 / p95 / p99, segundos de downtime e nota de SLA (≥99,9 / ≥99,5 / ≥99,0) para janelas de 1h, 24h, 7d e 30d, em texto ou JSON
- **Dashboard HTML estático** — página de status autossuficiente para hospedar em qualquer lugar ou enviar ao cliente
- **Exportação CSV** — histórico completo de checks por alvo
- **Backup e restauração** — `pulsewatch backup ARQUIVO` grava uma cópia consistente (seguro com o `watch` rodando); `pulsewatch restore ARQUIVO` valida integridade e schema antes de substituir o banco atomicamente, então um backup corrompido nunca toca os dados vivos
- **Armazenamento SQLite** — um único arquivo; resultados antigos são removidos com `pulsewatch prune --days N` ou automaticamente com `retention_days` na configuração
- **Zero dependências de runtime** — apenas `urllib`, `socket`, `ssl` e `sqlite3` da biblioteca padrão

## Início rápido

```bash
git clone https://github.com/Sampaio12/pulsewatch.git
cd pulsewatch
pip install -e .

pulsewatch init
pulsewatch add minha-api https://api.exemplo.com/health --interval 60
pulsewatch add postgres db.exemplo.com:5432 --kind tcp
pulsewatch check        # uma rodada de checks (exit code 2 se algo estiver fora)
pulsewatch watch        # monitoramento contínuo
pulsewatch report --window 24h
pulsewatch dashboard --output dashboard.html
pulsewatch backup pulsewatch-backup.db
pulsewatch restore pulsewatch-backup.db --force   # pare o watch antes
```

## Uso responsável

Monitore apenas sistemas seus ou com autorização. Mantenha intervalos razoáveis (≥ 5 s; padrão 60 s) para nunca sobrecarregar serviços de terceiros.

## Licença

MIT — © 2026 Marcelo Sampaio. Veja [LICENSE](LICENSE).
