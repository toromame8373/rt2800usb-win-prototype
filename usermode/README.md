# WinUSB ユーザーモード + Wintun 方式 (v0.3.5 試作)

カーネルドライバ (`../driver/`) はテスト署名モードが要るため、
署名済み部品を借りる方式の試作です。

- **WinUSB** (Windows 標準・Microsoft 署名済み) で USB アクセス
- **Wintun** (署名済み仮想アダプタ) で有線扱いネットワークアダプタとして認識

## できること (試作範囲)

- USB 列挙、チップ ID、EEPROM/MAC 読み出し
- ファームウェアロード (rt2870.bin は同梱なし、利用者が供給)
- MAC/BBP/RF 初期化、チャネル設定
- アクティブスキャン表示 (プローブ送信 + ビーコン/プローブ応答解析、WPA2-PSK/WPA3-SAE/PMF 判定)
- Wintun アダプタ生成・セッションの骨格

未実装: 接続 (MLME/SAE)、鍵、データパス転送。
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

## v0.3.2 修正 (実機 scan で FW ロード時 error 121)

実機 (chipset=0x2860) で `info` は成功したが、`scan` の FW ロードで
`WinUsb_ControlTransfer failed: error 121` (セマフォタイムアウト) になった。
Linux rt2800usb / rt2800lib と照合し、以下を修正:

- **USB_DEVICE_MODE の wValue/wIndex が逆だった**: モードは wValue、
  wIndex=0 が正しい (Linux `rt2x00usb_vendor_request_sw` →
  `usb_control_msg(value=mode, index=0)`)。v0.3.1 は wValue=0,
  wIndex=8 を送っていた。
- **メールボックスアドレス誤り**: H2M_MAILBOX_CSR/CID は
  0x7010/0x7014 (STATUS 0x701c も追加)。v0.3.1 の 0x0408/0x040c は
  HOST_CMD_CSR 周辺の別レジスタだった。
- **レジスタアクセスは MULTI_READ/WRITE が正規** (Linux
  `rt2x00usb_register_read/write`)。SINGLE_READ が MAC_CSR0 に
  たまたま答えたため `info` 成功で隠れていた。
- FW ロード前後を Linux 順序に: AUTOWAKEUP_CFG=0 → CSR ready 待ち →
  WPDMA 停止 → AutoRun 検出 (DEVICE_MODE IN wValue=0x11、AutoRun なら
  書き込み省略) → 64B チャンク MULTI_WRITE → CID/STATUS=~0 →
  DEVICE_MODE(FIRMWARE) → PBF ready 待ち → WPDMA 停止 →
  BBP_AGENT/MAILBOX_CSR/INT_SRC 初期化 → MCU_BOOT_SIGNAL。
- 診断ログ追加: 各段階・進捗・失敗時の req/dir/wValue/wIndex/len/
  試行回数/エラー/経過ms を `[diag]` で表示。制御転送タイムアウトを
  1000ms に設定し、タイムアウト時はパイプをリセットして最大3回再試行
  (Linux の再試行方式に合わせた)。
- カーネル側 `driver/rt2870_proto.c` にも同じ3点 (MULTI 化、
  メールボックスアドレス、DEVICE_MODE 順序) を反映。

実機での再確認待ち: `scan` で `[diag] fw:` ログがどこまで進むか。

## v0.3.3 修正 (実機 scan で FW ロード成功・0 networks)

実機で FW ロード成功 (MCU started, radio enabled) したが scan は
0 networks だった。Linux `rt2800usb_enable_radio()` +
`rt2800_enable_radio()` と照合し、以下を修正:

- **USB_DMA_CFG (0x02a0) を書いていなかった**: RX_BULK_EN /
  TX_BULK_EN が立たないと bulk パイプへフレームが流れない。
  集約 (aggregation) は Linux 同様 OFF、timeout 128。
- **WPDMA TX/RX DMA が無効のままだった**: FW ロード時に止めた
  DMA を再有効化していなかった。MAC TX 有効化 → WPDMA 有効化 →
  MAC RX 有効化の Linux 順序にした。
- **init_registers 相当がほぼ無かった**: DEVICE_MODE(RESET)、
  基本レート、BCN/BKOFF、TX_SW_CFG、TX_LINK/TIMEOUT/RTY、MAX_LEN、
  PBF、保護設定、XIFS、US_CYC_CNT、フォールバック表などを追加
  (WCID/IVEIV/ビーコン表クリアはスキャン用途では省略)。
- **RX フィルタ**: DROP_NOT_TO_ME が立っていたため、監視用
  フィルタ (broadcast/multicast/自分宛て以外も受信) に変更。
- **BBP 初期値**: 実機 revision 0x0103 (>= RT2860D) 用の
  BBP69=0x16 / 73=0x12 / 84=0x19 に分岐。アンテナチェーン設定
  (BBP1/BBP3、RF2 アンテナビット、EEPROM NIC_CONF0 由来) と
  チャネル毎 BBP 調整 (62/63/64/75/82/86) を追加。
- **MCU_WAKEUP** を radio 有効化前に送信。
- **RX レイアウト修正**: RT2860 の RXWI は 16 バイトなので
  802.11 フレームは offset 20 (従来 28 前提 + 探索だった)。
  RXINFO の pkt_len / RXWI の MPDU 長で正規解析し、集約転送も
  フレーム単位で辿る。RSSI は RXWI から概算表示用に取得。
- **プローブ送信実装**: TXINFO+TXWI+probe request を AC_VO
  (先頭 bulk-OUT) へ各チャネル2回送信。`--no-probe` で無効化。
- **診断ログ**: チャネル毎 rx_frames/rx_bytes/timeouts/bad、
  最初の RX フレーム情報、RX_STA_CNT を `[diag]` で表示。
- カーネル側にも USB_DMA_CFG / WPDMA 有効化 / RX フィルタ /
  BBP revision 分岐を反映。

実機での再確認待ち: `.\rt2870-usermode.exe scan` の `[diag]` ログ
(特に ch 毎 rx_frames と probe TX 結果)。

## GUI 版 (rt2870-gui.exe)

同じ zip に同梱。スキャン結果一覧 (ch/SSID/BSSID/セキュリティ/RSSI)
と LED 点灯/消灯/点滅ボタン付き。

1. `rt2870.bin` を exe の隣に置く。
2. `rt2870-gui.exe` を起動し「Init (FW load)」。
3. 「Scan」で結果一覧、「LED On/Off/Blink」で LED 制御
   (MCU_LED、点滅は 500ms 間隔でトグル)。

CLI でも `.\rt2870-usermode.exe led on|off|blink` が使えます。

## v0.3.4 修正 (実機 scan で USB_DMA_CFG 書き込みが error 31→22)

FW ロードと MCU_WAKEUP (0x31) の直後、USB_DMA_CFG (0x02a0) への
USB_MULTI_WRITE が error 31 (stall) → error 22 で終了した。
Linux 照合の結果、書き込み方式 (MULTI_WRITE、wValue=0、
wIndex=アドレス) 自体は正しく、順序が誤っていた:

- Linux は probe 時に init_registers (DEVICE_MODE RESET 含む) を
  済ませてから enable_radio で USB_DMA_CFG を書く。v0.3.3 は
  USB_DMA_CFG を先に書いていた。順序を入れ替え、書く前に
  wait_wpdma_ready (WPDMA_GLO_CFG busy 待ち) も追加。
- MCU_WAKEUP は Linux では PCI 専用 (rt2800pci STATE_AWAKE)。
  rt2800usb は RADIO_ON で直接 enable_radio へ行くため送信を削除。
- stall した制御パイプはリセットしないと halt のままで、再試行が
  全て error 22 になる。v0.3.3 はタイムアウト時しかリセットして
  いなかったため、全エラーでリセットしてから再試行するよう修正
  (Linux usb_control_msg は内部で halt を解除する)。
- USB_DMA_CFG は旧値読み出し・書き込み・読み戻しを `[diag]` 表示。
  失敗しても終了せず、RX 有効化直前にもう一度試行し、それでも
  ダメなら診断カウンタ取得のため scan を続行する。
- カーネル側も InitMacRegisters → USB_DMA_CFG の順序に修正。

## v0.3.5 修正 (実機 v0.3.4: USB_DMA_CFG stall 後、全制御転送 error 22)

- halt 解除: `WinUsb_ResetPipe(0)` は bulk/interrupt パイプ用で、
  制御パイプの halt は解除できていなかった。再試行のたびに
  ResetPipe → 標準 `CLEAR_FEATURE(ENDPOINT_HALT)` (EP0) →
  `WinUsb_Free`/`WinUsb_Initialize` 再オープン、と段階を上げる。
  WinUSB にデバイスリセット API は無い (PnP 再列挙が必要)。
- USB_DMA_CFG の値: RX_BULK_AGG_LIMIT が Linux と違っていた。
  Linux は `((rx_limit 128 * DATA_FRAME_SIZE 2432)/1024)-3 = 45`、
  v0.3.4 は 3840 で計算して 221 だった。45 に修正し、書き込みを
  base フィールド → bulk 有効化ビットの2段に分けて、どちらで
  stall するか分かるようにした。
- ログ抑制: 失敗は再試行ごとに1行出していたのを、リクエスト
  ごとに要約1行に変更。error 22 が続く場合は control_dead を
  ラッチして以後の制御転送を即失敗させ、早期に終了する
  (デバイスを挿し直して再実行)。
