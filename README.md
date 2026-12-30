# rt2800usb → Windows 移植 調査・最小骨格 (WLI-UC-G300N / RT2870F)

対象 USB ID: `USB\VID_0411&PID_00E8` (BUFFALO WLI-UC-G300N, RT2870+RT2820, 802.11b/g/n 2.4GHz)。
実機インストール・署名・接続は未実施。本リポジトリは骨格とホスト側ロジック検証のみ。

## 規模感 (Linux mainline 実測, 2026-12-30 時点 sparse checkout で wc -l)

rt2x00 全体 47,114 行 (他チップ含む)。本チップ関連の概算:

| 部品 | 行数 |
|---|---|
| rt2800lib.c (MAC/BBP/RF/EEPROM/校正) | 12,344 |
| rt2800.h (レジスタ定義) | 3,201 |
| rt2800usb.c/.h | 1,375 |
| rt2x00usb.c/.h | 1,271 |
| rt2x00 共通 (dev/mac/queue/link/config/crypto/firmware 等) | 約 6,000 |
| **合計** | **約 24,000 行** |

ただし Linux は mac80211/cfg80211 が MLME (スキャン結果管理・認証/接続状態機械・
鍵管理・省電力・集約 BA 等) を担う。Windows ではその相当部を WDI/WiFiCx の
タスク/OID 契約に合わせて自前実装する必要があり、単純移植ではなく
「レジスタ操作層の流用 + MLME/データパス新規」になる。実働可能な STA まで
数万行規模、工数は月単位が現実的。USB 列挙+FW ロードだけなら数百行。

## Windows モデル選択

- 旧 Native WiFi (NDIS 6.x miniport + OID_DOT11_*) : Vista〜Win10 時代。新規採用非推奨。
- WDI (Win10〜): NDIS miniport + wdiwifi.sys 上位。Microsoft は保守モードと明言。
- **WiFiCx (Win11〜, 推奨)**: KMDF + NetAdapterCx 上のクラス拡張。制御は WDI 由来の
  TLV コマンド (OID_WDI_TASK_SCAN / CONNECT / ROAM 等) を EvtWifiDeviceSendCommand で受け、
  データパスは NetAdapterCx の NET_RING キュー。FW ロードは
  EvtDevicePrepareHardware 内で自前実施 (WDI_TASK_OPEN は廃止)。
- 要件: WDK + VS、KMDF 1.33 / NetAdapterCx 2.2+ (Win11 21H2〜)、
  署名は EV 証明書 + Partner Center attestation (HLK なし可、Win10/11 desktop のみ)
  または HLK。開発中は testsigning。未署名 .sys は通常起動ではロード不可。

必須実装面 (STA 最小): デバイス/アダプタ能力申告、スキャン、接続/ローム/切断、
鍵設定 (PTK/GTK/IGTK)、データ TX/RX (802.3⇔802.11 変換はドライバ側、集約・再送・
QoS キュー)、省電力、電源管理 (D0/D3, USB selective suspend)、規制ドメイン/チャネル、
MAC アドレス (EEPROM 読出)、統計・リンク品質通知。

## WPA3-SAE 申告の仕組み (WiFiCx)

1. `WifiDeviceSetDeviceCapabilities`: `WIFI_DEVICE_CAPABILITIES.SAEAuthenticationSupported=TRUE`
2. `WifiDeviceSetStationCapabilities`: `MFPCapable=TRUE` (PMF 必須)、
   UnicastAlgorithmsList に `DOT11_AUTH_ALGO_WPA3_SAE (=9) + DOT11_CIPHER_ALGO_CCMP`、
   MulticastMgmtAlgorithmsList に `DOT11_AUTH_ALGO_WPA3_SAE + DOT11_CIPHER_ALGO_BIP`。
   (旧 WDI では WDI_AUTH_ALGO_WPA3_SAE、Native WiFi 列挙でも値 9)
3. 接続時 OS が OID_WDI_TASK_CONNECT で SAE を指定。ドライバは
   `NDIS_STATUS_WDI_INDICATION_SAE_AUTH_PARAMS_NEEDED` で Commit/Confirm パラメータを
   OS に要求し、OS が計算した SAE フレーム要素を Auth フレームとして送受信する。
   つまり SAE 暗号自体は Windows 側、ドライバは生の管理フレーム TX/RX と
   PMF (CCMP による robust mgmt 暗号化、BIP 検証はソフト可) を担う。

RT2870 での成立性: SAE/PMF は原理的にはホスト側処理で可能 (11n ハードでも
CCMP は HW/ソフト両可)。ただし rt2x00 では HW 暗号有効時に管理フレーム暗号化の
分離が既知の難所 (Linux でも nohwcrypt 前提の議論あり)。全フレーム
ソフト暗号 (CCMP/BIP を CPU) に寄せれば回避可能だが性能と実装量は増える。
「申告だけ」なら数行、実際に WPA3 AP へ繋ぐには上記全てが必要。

## 最小プロトタイプ (本骨格)

- `driver/rt2870_proto.c` : KMDF USB 列挙 (WdfUsbTargetDeviceCreateWithParameters)、
  インタフェース/パイプ取得、ベンダリクエストによるレジスタ R/W、
  rt2870.bin のスライス選択→0x3000 へ multi-write→USB_DEVICE_MODE/FIRMWARE 起動、
  WiFiCx 能力申告 (SAE 含む) の骨格。未実装部は TODO 明示。
  ※ WDK が無い環境のため .sys は未ビルド。WDK サンプル (WiFiCx client sample) の
    プロジェクトへ組み込む前提で、API 名は Microsoft Learn 記載に準拠したが
    実ビルド検証は未了。
- `driver/rt2870_proto.inf` : VID_0411&PID_00E8 向け INF 骨格 (要 WDK で検証)。
- `host-test/` : FW スライス選択・検証ロジックのホスト側単体テスト。
  `make -C host-test test` で gcc ビルド・実行可能 (実測済み範囲はここまで)。

FW ロード要点 (Linux rt2800usb 準拠): rt2870.bin は 4096/8192 バイト。
RT2870 は後半 4096 バイト (offset=4096) を FIRMWARE_IMAGE_BASE=0x3000 へ
USB_MULTI_WRITE ベンダリクエストで書き、H2M_MAILBOX 初期化後
USB_DEVICE_MODE + USB_MODE_FIRMWARE で 8051 MCU を起動する。

## ライセンス判定

- Linux rt2x00/rt2800 系は SPDX `GPL-2.0-or-later`。派生コードは GPL-3.0 で
  公開可能 (or-later の選択)。本骨格の新規コードも GPL-3.0-or-later とする。
- `rt2870.bin` は GPL ではなく「再配布可・改変不可・Ralink HW 用」
  (linux-firmware LICENCE.ralink-firmware.txt)。同梱する場合はライセンス文を
  添え、GPL 部分と分離明示すること。本骨格には含めていない。
- WDK ヘッダ/ライブラリ・WiFiCx は Microsoft の条件に従う (ソース公開自体は可)。
  署名済みバイナリ配布時は GPL のソース提供義務が残る点に注意。

## 結論

列挙+FW ロードの最小形は現実的 (本骨格)。WPA3 申告の仕組みも明確。
ただし実用 STA 化は mac80211 相当の MLME/データパス新規実装を含む
数万行・月単位の作業で、署名 (EV+attestation) も別途必要。

## 第2段階 (v0.2.0, 2026-12-30)

実装済み:
- `driver/rt2870_proto.vcxproj`: WiFiCxサンプル準拠のプロジェクト
  (NetAdapterDriver/WifiDriverプロパティ、KMDF 1.33、
  NetAdapterCx 2.5/WiFiCx 1.2、WificxTLVGenParse.lib)。
- `.github/workflows/build.yml`: windows-2022ランナー (WDK導入済み) で
  msbuild→テスト署名→Inf2Cat→カタログ署名→artifact。host-testもCI実行。
- INF: `.NT.Wdf`セクション、NetAdapterキーワード、LowerRange=wlan,ethernet、
  BusType=15、Characteristics=0x84、DriverVer 0.2.0.0。
- ドライバ本体: USB列挙とパイプ検出 (ログ出力)、MAC_CSR0でチップID確認、
  EEPROM読み出し (MACアドレス取得)、FWロード、MAC/BBP初期化
  (EEPROM BBP上書き表含む)、MAC/BSSID設定、RXフィルタ、
  チャネル設定 (RT2820はRFCSR方式ではなくRF1〜RF4をRF_CSR_CFG0経由で
  書く方式。freq offset/TX power埋め込み、bit2トグル3回書き)、
  スキャンワーカ骨格、アダプタ生成とTX/RXキュー生成、
  EvtWifiDeviceSendCommand (現状は全コマンドNOT_SUPPORTED)。
- `driver/scan_logic.h`: チャネル表、ビーコン/プローブ応答解析
  (SSID/チャネル/RSNのWPA2-PSK・WPA3-SAE・PMF・CCMP・BIP判定)、
  プローブ要求生成。ホストテスト合格 (`make -C host-test test`)。
- ベンダリクエスト定数を修正 (USB_SINGLE_READ=0x03、USB_MULTI_READ=0x07、
  USB_EEPROM_READ=0x09)。

未実装・未確認:
- rt2870.binの供給経路 (ドライバストア/レジストリから読む形を想定。
  現状はLoadFirmware未呼び出しでRadioReady=FALSE、スキャンは空回り)。
- bulk IN常時投入とビーコン収集、プローブ要求送信 (TXINFO/TXWI)、
  BSSエントリのWiFiCx indication、OID_WDI_TASK_SCANのM3/M4。
- 接続/ローム/鍵設定/データパス、EFUSE読み出し、MACレジスタ初期化の全列。
- 実機descriptor (パイプ本数)、実機EEPROM値、CIでの実ビルド結果。

## SAE/PMF 接続管理の設計

1. 申告は実装済み (SAEAuthenticationSupported、MFPCapable、
   unicast=WPA3_SAE+CCMP、multicast mgmt=WPA3_SAE+BIP)。
2. 接続時、OSがOID_WDI_TASK_CONNECTでSAEを指定。ドライバは
   NDIS_STATUS_WDI_INDICATION_SAE_AUTH_PARAMS_NEEDEDでCommit/Confirm
   パラメータをOSへ要求し、OSが計算した要素をAuthenticationフレーム
   (seq 1-4) として送受信する。SAE暗号自体はWindows側。
3. ドライバ側の責務: 生の管理フレームTX/RX、PMF (robust管理フレームの
   CCMP暗号化、BIP検証)、鍵設定 (PTK/GTK/IGTK) のHW/ソフト暗号への反映。
   rt2x00ではHW暗号時の管理フレーム分離が難所のため、全フレーム
   ソフト暗号 (CCMP/BIPをCPU) を第一候補とする。
4. 前提としてスキャン→認証/接続のMLME状態機械が先に必要。

## テスト署名手順 (自分用)

順序厳守: ①.sys署名 → ②Inf2Catで.cat生成 → ③.cat署名。
CI artifactにはテスト証明書 (.cer) が同梱される。

```cmd
:: 管理者コマンドプロンプト。Secure Boot有効だと弾かれる場合がある
bcdedit /set testsigning on
:: 再起動し「テスト モード」表示を確認
certmgr /add rt2870_test.cer /s /r localMachine root
certmgr /add rt2870_test.cer /s /r localMachine trustedpublisher
pnputil /add-driver rt2870_proto.inf /install
:: 戻す場合: bcdedit /set testsigning off + 再起動、証明書削除
```

メモリ整合性 (HVCI) 有効環境ではテスト署名ドライバが弾かれる場合がある。
配布用にはEV証明書+Partner Center attestation署名が別途必要で、
無料の公開署名サービスは無い。

CI実測 (2026-12-30): GitHub Actions run 52684199339 成功。
.sysビルド、テスト署名、Inf2Cat (x86 bin配下) による.cat生成、
カタログ署名まで通り、artifactに sys/inf/cat/cer が揃った。
実機インストール・ロード・スキャンは未実施。

## WinUSB ユーザーモード + Wintun 方式 (v0.3.0, 2026-12-30)

テスト署名の壁を避けるため、署名済み WinUSB (USB アクセス) +
Wintun (有線扱い仮想アダプタ) を借りるユーザーモード試作を
`usermode/` に追加。列挙・チップ/EEPROM・FW ロード供給経路
(rt2870.bin は同梱なし)・初期化・パッシブスキャン表示・
Wintun アダプタ生成骨格まで。接続/転送は未実装、実機未確認。
詳細と手順は `usermode/README.md`。
