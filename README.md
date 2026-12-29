# Nova Trading Proof

Публичная независимая проверка баланса торгового счёта **Т-Инвестиций** через **GitHub Actions + Sigstore + GitHub Pages** (0 ₽, без раскрытия позиций, сделок и номера счёта).

- **Страница с графиком и журналом проверок:** https://confeden.github.io/nova-trading-proof/
- **Логи запусков:** https://github.com/confeden/nova-trading-proof/actions
- **Sigstore-аттестации:** https://github.com/confeden/nova-trading-proof/attestations

## Как это работает
1. Раз в час на независимом раннере `ubuntu-latest` запускается [`scripts/verify_balance.py`](scripts/verify_balance.py) (чистый stdlib Python 3, без сторонних пакетов).
2. Скрипт проверяет закреплённый SHA-256 корневого сертификата Минцифры (`certs/RussianTrustedRootCA.pem`) и делает строгий TLS-запрос напрямую к `invest-public-api.tbank.ru`:
   - `GetPortfolio` → берётся **только** `totalAmountPortfolio` (позиции отбрасываются в памяти);
   - `GetOperationsByCursor` → фильтр **только** `OPERATION_TYPE_INPUT` / `OPERATION_TYPE_OUTPUT` (подтверждает сумму пополнений и выводов);
   - `GetCandles` (`TCS70A106DL2`) → цена `TMON@` для безрискового ориентира.
3. Токен хранится в зашифрованных GitHub Secrets (`TINVEST_RO_TOKEN`, права Read-Only строго на один счёт) и никогда не попадает в код, логи или `docs/history.json`.
4. `actions/attest-build-provenance@v2` подписывает `docs/history.json` через Sigstore/Rekor.
5. `github-actions[bot]` коммитит новую точку и публикует обновлённую страницу на GitHub Pages.

## Проверка подлинности вручную
```bash
gh attestation verify docs/history.json --repo confeden/nova-trading-proof
```
