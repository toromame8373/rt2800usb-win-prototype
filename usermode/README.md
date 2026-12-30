# WinUSB ユーザーモード + Wintun 方式 (v0.3.1 試作)

カーネルドライバ (`../driver/`) はテスト署名モードが要るため、
署名済み部品を借りる方式の試作です。

- **WinUSB** (Windows 標準・Microsoft 署名済み) で USB アクセス
- **Wintun** (署名済み仮想アダプタ) で有線扱いネットワークアダプタとして認識

## できること (試作範囲)

- USB 列挙、チップ ID、EEPROM/MAC 読み出し
- ファームウェアロード (rt2870.bin は同梱なし、利用者が供給)
- MAC/BBP/RF 初期化、チャネル設定
- パッシブスキャン表示 (ビーコン解析、WPA2-PSK/WPA3-SAE/PMF 判定)
- Wintun アダプタ生成・セッションの骨格

未実装: プローブ送信、接続 (MLME/SAE)、鍵、データパス転送。
つまり現時点では「アダプタとして見える」ところまでで、通信はできません。

## 手順

1. WLI-UC-G300N を挿し、Zadig 等で対象デバイスのドライバを
   **WinUSB** に差し替える (このデバイスだけ。戻す場合は
   デバイスマネージャーでドライバを削除して再認識)。
2. `rt2870.bin` (linux-firmware 収録、再配布可・改変不可) を
   exe の隣に置く。
3. 実行:

```powershell
.\rt2870-usermode.exe list
.\rt2870-usermode.exe info
.\rt2870-usermode.exe scan
```

4. Wintun: https://www.wintun.net/ から `wintun.dll` (amd64) を
   exe の隣に置く (同梱していません)。

```powershell
.\rt2870-usermode.exe wintun-check
# 管理者 PowerShell で:
.\rt2870-usermode.exe wintun-create
```

`wintun-create` はアダプタ「RT2870」を作って 5 秒パケットを読み、
終了時に削除します。ネットワーク接続一覧に有線アダプタとして出ます。

## ビルド

```sh
make -C usermode        # mingw-w64 クロスビルド
```

## 注意

- 実機未確認 (WinUSB 経由のレジスタ R/W、bulk IN の RX レイアウト)。
- WinUSB 差し替え中は通常の無線 LAN としては使えません。
- ライセンス: 本コードは GPL-3.0-or-later。rt2870.bin と
  wintun.dll は各ライセンスに従い、ここには含めていません。

## v0.3.1 バグ修正

- BBP 書き込みで PCI/SoC 専用の BBP_RW_MODE (parallel) ビットを
  立てていたのを修正 (USB は serial)。BBP 初期化が効かない可能性が
  あった最重要修正。
- BBP/RF busy・MAC_CSR0 ready のタイムアウト時に、そのまま書き込んで
  成功扱いしていたのをエラーに変更。
- レジスタ書き込み・EEPROM 読み出し・ファームウェア書き込みの
  短い転送 (short transfer) を成功扱いしていたのを修正。
- `--fw` 指定ファイルが読めないとき、別の rt2870.bin へ黙って
  フォールバックしていたのを修正。`--dwell` と未知オプションの
  検証を追加。
- スキャン中 bulk IN エラー (デバイス取り外し等) で busy-loop し
  成功扱いしていたのを修正。timeout policy 設定失敗時はスキャン拒否。
- BSS 更新で既知チャネルが 0 に上書きされる問題、SSID 内制御文字の
  コンソール出力、RSN IE の切り詰め誤読を修正。
- wintun.dll は exe の隣からのみ読むよう変更 (cwd/PATH 探索を廃止)。
