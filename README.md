# Sentinel Deception 2027

Key Vault の「おとりの鍵（ハニートークン）」を、今の標準機能だけで作って Microsoft Sentinel で検知する検証環境です。
コミュニティ版の Microsoft Sentinel Deception（Honey Tokens）ソリューションはレガシー扱いになっているため、
検知の考え方だけを残し、配る仕組みを Bicep に置き換えています。

> A lab that plants decoy secrets (honeytokens) in Azure Key Vault and detects any read with Microsoft Sentinel,
> using only built-in features. English summary at the end.

> [!WARNING]
> 検証用です。本番環境にそのまま入れないでください。本番に入れるときの注意は解説記事を参照してください。
> これは個人の検証であり、Microsoft の公式なツールではありません。サポートはありません。

## 作られるもの

| リソース | 場所 | 中身 |
|---|---|---|
| リソース グループ `rg-honeytoken-lab` | 指定したリージョン | 片付けのとき丸ごと消す |
| Key Vault（RBAC） | 同上 | 業務用に見せかけたシークレット 3 つ、おとり 2 つ。値はランダムで、どこにも使われていない |
| 診断設定 | Key Vault | 監査ログ（`audit` カテゴリ）を Sentinel のワークスペースへ送る |
| ロールの割り当て | Key Vault | テストする人に Key Vault Secrets Officer |
| Watchlist `HoneyTokens` | Sentinel のワークスペース | おとりの名前と Key Vault 名の一覧 |
| 分析ルール 2 本 | Sentinel のワークスペース | おとりが読まれた（High）／Key Vault の診断設定が変えられた（Medium） |
| 攻撃役の VM（オプション） | `rg-honeytoken-lab` | VNet、プライベート エンドポイント、パブリック IP なしの Linux VM。VM のマネージド ID に Key Vault Secrets User |

攻撃役の VM は、組織のポリシーで Key Vault のパブリック ネットワーク アクセスが無効にされる環境向けです。
乗っ取られたサーバーの ID で鍵を読まれる、という状況も再現できます。

## 前提

- Microsoft Sentinel を有効にした Log Analytics ワークスペース
- AzureActivity がワークスペースに届いていること（診断設定の変更を検知するルールで使う）
- サブスクリプションの所有者（ロールの割り当てを作るため）
- Azure CLI と Bicep

## デプロイ

```bash
WS=/subscriptions/<sub-id>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<workspace>
ME=$(az ad signed-in-user show --query id -o tsv)

az deployment sub create -l eastus -n ht-lab -f infra/main.bicep \
  -p workspaceResourceId=$WS testerObjectId=$ME deployAttackerVm=true
```

おとりの名前は `decoySecretNames` で変えられます。実在のシークレットの命名規則に合わせてください。

## 試す

```bash
# 攻撃役の VM から、すべてのシークレットを一覧して読む
az vm run-command invoke -g rg-honeytoken-lab -n vm-ht-attacker \
  --command-id RunShellScript --scripts @scripts/attack-sim.sh --parameters "<vault-name>"
```

約 10 分で、Defender ポータル（または Sentinel）にアラート「HoneyTokens: decoy Key Vault secret accessed」が出ます。
作者の検証では、読んでからアラートまで約 8.5 分でした（ログの取り込みに約 4 分、ルールの実行間隔が 5 分）。

## 片付け

```powershell
./scripts/cleanup.ps1 -WorkspaceResourceId $WS
```

リソース グループの削除、Key Vault の完全削除（purge）、Watchlist と分析ルールの削除を行います。

## 分かっていること

- Bicep（ARM）でシークレットを作る操作は `SecretResourcePut` として記録され、ルールには引っかかりません
- ネットワークで拒否された読み取りも `SecretGet`（403 Forbidden）として記録され、検知されます
- ログの取り込みが遅れると、同じ読み取りでアラートが 2 回出ることがあります。インシデントのまとめ（24 時間）を有効にしています
- ユーザーとマネージド ID では、呼び出し元の列が違います（`..._objectidentifier_g` と `identity_claim_oid_g`）。ルールは両方を見ています

## English summary

Deploys a Key Vault with decoy secrets, streams its audit logs to Microsoft Sentinel, and adds a watchlist plus two scheduled
analytics rules (decoy secret read, Key Vault diagnostic setting changed). An optional VM reaches the vault through a private
endpoint for tenants where policy disables public network access. Lab use only; not an official Microsoft tool; no support.

## License

MIT
