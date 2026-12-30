# WinUSB ユーザーモード + Wintun 方式 (v0.4.2 試作)

カーネルドライバ (`../driver/`) はテスト署名モードが要るため、
署名済み部品を借りる方式の試作です。

- **WinUSB** (Windows 標準・Microsoft 署名済み) で USB アクセス
- **Wintun** (署名済み仮想アダプタ) で有線扱いネットワークアダプタとして認識

## できること (試作範囲)

- USB 列挙、チップ ID、EEPROM/MAC 読み出し
- ファームウェアロード (rt2870.bin はリリース zip に同梱)
- MAC/BBP/RF 初期化、チャネル設定
- アクティブスキャン表示 (プローブ送信 + ビーコン/プローブ応答解析、WPA2-PSK/WPA3-SAE/PMF 判定)
- **接続**: WPA3-SAE (group 19, Hunting-and-Pecking) / WPA2-PSK / オープン、
  認証・アソシエーション・4-way handshake・グループ鍵更新、
  PMF (BIP 検証、SA Query、保護 deauth)、ソフトウェア CCMP データ送受信
- **DHCP** クライアント、ゲートウェイ ARP/ping、DNS クエリでの疎通確認
- GUI: スキャン一覧から選択して接続/切断、LED 点灯/消灯/点滅
  (接続中は LED 常灯、切断で消灯)
- Wintun アダプタ生成・セッションの骨格 (転送は未実装)

未実装: Wintun 経由の Windows ネットワーク統合 (接続は本アプリ内のみ)、
SAE Hash-to-Element (H2E)、HT (802.11n) レート、ローミング。
実機で認証・アソシエーション・4-way handshake (msg1〜4、GTK設置) の
成功を確認済み。DHCP以降は実機確認中。

## 手順

1. WLI-UC-G300N を挿し、Zadig 等で対象デバイスのドライバを
   **WinUSB** に差し替える (このデバイスだけ。戻す場合は
   デバイスマネージャーでドライバを削除して再認識)。
2. `rt2870.bin` (linux-firmware 収録、再配布可・改変不可) は
   リリース zip に同梱済みです。ソースからビルドした場合は
   exe の隣に置いてください。
3. 実行:

```powershell
.\rt2870-usermode.exe list
.\rt2870-usermode.exe info
.\rt2870-usermode.exe scan
.\rt2870-usermode.exe connect <SSID> <パスワード>
.\rt2870-usermode.exe connect <SSID> <パスワード> --hold 0
.\rt2870-usermode.exe led on
.\rt2870-usermode.exe led off
.\rt2870-usermode.exe led blink
```

`connect` はスキャンして SSID を探し、SAE が使えれば WPA3-SAE、
駄目なら WPA2-PSK を試します (`--sae` / `--wpa2` で固定、
`--bssid` で AP 指定)。接続後 DHCP で IP を取り、ゲートウェイ
ping と DNS クエリで疎通を確認して、既定 60 秒接続を保持します
(`--hold 0` は Ctrl+C まで)。GUI (`rt2870-gui.exe`) では
Init → Scan → 一覧で選択 → パスワード入力 → Connect です。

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

- スキャンは実機確認済み (v0.3.5、3 ネットワーク検出)。
  接続以降 (認証/4-way/DHCP) は実機未確認。失敗時は `[conn]` /
  `[diag]` ログをそのまま貼ってください。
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

## v0.3.5 修正 (実機 scan 成功) と LED 修正

- USB_DMA_CFG の RX_BULK_AGG_LIMIT を Linux 式の 45 に修正
  (v0.3.4 は 221 で PBF 予算超過、書き込みが stall していた)。
  書き込みを base → bulk 有効化の 2 段に分割。
- 制御パイプ halt 解除を段階化 (ResetPipe → CLEAR_FEATURE →
  インターフェース再オープン)。解除できない場合はラッチして
  error 22 の大量出力を止め、挿し直し案内を出す。
- LED: 「オンにすると点滅し、オフにできない」不具合を修正。
  従来は Linux の ASSOC モード値 (on=0x60) を送っており、MCU が
  通信アクティビティで点滅させていた。RADIO 値 (on=0x20/off=0x00)
  と LED_CFG 色モード (3=常灯/0=消灯) で常灯/消灯に固定。
  接続中は LED 常灯、切断で消灯。

## v0.4.0 接続機能

- 認証 (オープン / SAE)、アソシエーション、4-way handshake
  (MIC・KDE 復号・GTK/IGTK 設置)、グループ鍵更新を実装。
  暗号は自前実装 (`crypto.h`: SHA-1/256、HMAC、PBKDF2、AES、
  鍵アンラップ、CCMP、CMAC / `sae.h`: P-256、SAE) で、
  host-test の既知ベクタ + SAE 両者シミュレーションで検証済み。
- データはソフトウェア CCMP (WCID 0xff、ハードウェア鍵なし)。
- PMF: BIP 検証 (ブロードキャスト deauth/disassoc)、SA Query
  応答、保護 deauth 送信。
- DHCP、ARP、ICMP ping、DNS クエリ、保持中の ARP/ICMP 応答。
- GUI にパスワード欄と Connect/Disconnect を追加。

## v0.4.1 GUIログ修正

- GUIログペインが改行されず確認できなかった問題を修正
  (printfのLFをEDIT用にCRLFへ変換、文字数上限を解除、自動スクロール)。
- GUIログを exe 隣の `rt2870-gui.log` にも追記保存するようにした
  (起動ごとに日時ヘッダ付き、開けない場合はカレントフォルダ)。

## v0.4.2 4-way完了判定の修正

- 実機で認証・アソシエーション・4-way msg1〜4・GTK設置まで成功した後、
  「waiting for 4-way handshake msg1」で失敗してdeauthする不具合を修正。
  原因: APはassoc応答直後にEAPOL msg1を送るため、アソシエーション
  待ちの受信処理 (集約フレーム一括処理) の中で4-way全体が完了する。
  v0.4.1はその後に完了フラグをリセットして来ないmsg1を再待ちしていた。
  リセットをアソシエーション前に移し、完了済みなら即次へ進む。
- グループ鍵更新 (msg5) が4-way完了直後に来た場合も完了として扱う。
  msg3再送へのmsg4再送時も完了フラグを立てる。
