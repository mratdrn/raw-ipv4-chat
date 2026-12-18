[English](#english) | [Türkçe](#turkce)

<a id="english"></a>

# Reliable chat over raw IPv4

This Python 3 application sets up a one-to-one text chat directly over raw IPv4 sockets without TCP or UDP. The server and client run in separate processes and use protocol number 253. Messages are UTF-8 JSON; each packet carries a 20-byte big-endian transport header, CRC-32 validation, and bidirectional Stop-and-Wait ARQ.

## Architecture and files

The project consists of seven Python files in the root directory. Only carrier.py imports socket.

**server.py** starts the server process, waits for HELLO from the client, and runs the shared chat loop.<br>
**client.py** starts the client process, sends HELLO, and runs the shared chat loop.<br>
**peer.py** handles shared command-line arguments, logging setup, the stdin reader thread, and the receive loop.<br>
**protocol.py** encodes and validates HELLO, CHAT, BYE, and ERROR JSON messages and guards ChatSession state transitions with a lock.<br>
**transport.py** runs bidirectional Stop-and-Wait ARQ with timeouts, retries, duplicate DATA re-ACKing, and endpoint, session, and loopback filtering.<br>
**packet.py** packs, parses, and CRC-32 checks the 20-byte big-endian transport header with a 512-byte payload limit.<br>
**carrier.py** opens the raw IPv4 socket with IP_HDRINCL=0, strips the IPv4 header using IHL * 4, and applies optional fault injection.

## Packet header format

Every transport segment consists of a fixed 20-byte big-endian header and a payload of up to 512 bytes.

| Bytes | Field | Size | Description |
| --- | --- | --- | --- |
| 0 | version | 1 byte | Protocol version, fixed to 1 |
| 1 | packet_type | 1 byte | 1 for DATA, 2 for ACK |
| 2-3 | src_endpoint_id | 2 bytes | Source endpoint ID, 1..65535 |
| 4-5 | dst_endpoint_id | 2 bytes | Destination endpoint ID, 1..65535 |
| 6-7 | session_id | 2 bytes | Session ID, 0..65535 |
| 8-9 | seq_num | 2 bytes | Sequence number; 0 in ACK packets |
| 10-11 | ack_num | 2 bytes | Acknowledgment number; 0 in DATA packets |
| 12-13 | payload_length | 2 bytes | Payload length in bytes, 0..512; 0 in ACK packets |
| 14-15 | reserved | 2 bytes | Alignment field, fixed to 0 |
| 16-19 | checksum | 4 bytes | CRC-32 over the header with zeroed checksum and the payload |

Packets that fail CRC-32 validation are dropped and logged as [REJECT]. Both directions run independent Stop-and-Wait ARQ starting at seq = 0, with a default timeout of 2.0s and 3 retries.

## Requirements

Python 3.10 or newer is required; the code was tested on Python 3.13.5. No external libraries are used, only the Python standard library.

Raw IPv4 sockets require an Administrator PowerShell window on Windows, or root or CAP_NET_RAW privileges on Linux. Inspecting loopback traffic in Wireshark requires Npcap with loopback capture enabled.

## Running the chat

Open two Administrator PowerShell windows in the project directory. On Linux, two root shells are enough.

Start the server in the first terminal:

```powershell
python server.py
```

Start the client in the second terminal:

```powershell
python client.py
```

Once both peers reach ACTIVE, type your message and press Enter. Type /quit to send BYE and close both processes.

| Flag | Server default | Client default |
| --- | --- | --- |
| --local-ip | 127.0.0.1 | 127.0.0.1 |
| --peer-ip | 127.0.0.1 | 127.0.0.1 |
| --local-id | 1 | 2 |
| --peer-id | 2 | 1 |
| --session-id | 1 | 1 |
| --name | Server | Client |
| --timeout | 2.0 | 2.0 |
| --retries | 3 | 3 |

Run python server.py --help or python client.py --help to see all options.

The screenshot below shows the HELLO handshake, bidirectional messaging, and clean /quit shutdown over raw IPv4 protocol 253:

![Live server and client raw IPv4 chat session](screenshots/live-chat-session.png)

## Fault injection and Wireshark verification

Both scripts accept --log-file and 1-based fault flags for manual testing of packet loss and corruption: --drop-data, --drop-ack, --corrupt-data, --corrupt-ack, --drop-all-data, and --drop-all-ack. Starting the client with --drop-data 2 drops the first chat packet and triggers a timeout and retransmission; the first DATA packet is the HELLO handshake.

```powershell
python client.py --drop-data 2
```

Starting the client with --corrupt-data 2 flips the last byte of that packet. The receiver rejects it on CRC-32 and waits for the retry.

Sample log output during a dropped DATA packet:

```text
INFO [SEND] ep=2->1 DATA seq=1 len=64 attempt=1/4
INFO [FAULT] DROPPED outgoing DATA(seq=1, len=84) (DATA #2)
WARNING [TIMEOUT] ep=2 no valid ACK for seq=1 (attempt 1/4)
WARNING [RETRANSMIT] ep=2->1 DATA seq=1 len=64 attempt=2/4
INFO [DATA OK] ep=1 accepted seq=1 len=64
INFO [SEND ACK] ep=1->2 ack=1
INFO [ACK OK] ep=2 received ACK=1
INFO [SEND OK] ep=2 DATA seq=1 acked on attempt 2/4
```

Filtering the loopback interface in Wireshark with ip.proto == 253 shows raw IPv4 packets carrying the 20-byte transport header and JSON payload with no TCP or UDP headers:

![Wireshark IPv4 protocol 253 capture](screenshots/wireshark-proto253.png)

---

<a id="turkce"></a>

# Ham IPv4 üzerinde güvenilir sohbet

Python 3 ile yazılmış bu uygulama, TCP veya UDP kullanmadan doğrudan ham IPv4 soketleri üzerinden bire bir metin sohbeti kurar. Sunucu ve istemci ayrı süreçlerde çalışır, protokol numarası olarak 253 kullanılır. Mesajlar UTF-8 JSON biçimindedir; her paket 20 baytlık big-endian taşıma başlığı, CRC-32 doğrulaması ve çift yönlü Stop-and-Wait ARQ ile taşınır.

## Mimari ve dosyalar

Proje kök dizinde yedi Python dosyasından oluşur. socket modülünü yalnızca carrier.py içe aktarır.

**server.py** sunucu sürecini başlatır, istemciden HELLO bekler ve ortak sohbet döngüsünü çalıştırır.<br>
**client.py** istemci sürecini başlatır, HELLO gönderir ve ortak sohbet döngüsünü çalıştırır.<br>
**peer.py** ortak komut satırı argümanlarını, günlük ayarlarını, klavye okuma iş parçacığını ve alım döngüsünü yönetir.<br>
**protocol.py** HELLO, CHAT, BYE ve ERROR JSON mesajlarını kodlayıp doğrular, ChatSession durum geçişlerini kilit altında korur.<br>
**transport.py** zaman aşımı, yeniden gönderim, yinelenen DATA için yeniden ACK ve uç nokta, oturum ve loopback filtrelemesiyle çift yönlü Stop-and-Wait ARQ yürütür.<br>
**packet.py** 20 baytlık big-endian taşıma başlığını ve 512 baytlık yük sınırını oluşturur, çözer ve CRC-32 ile doğrular.<br>
**carrier.py** IP_HDRINCL=0 ile ham IPv4 soketini açar, IHL * 4 ile IPv4 başlığını ayırır ve isteğe bağlı hata enjeksiyonunu uygular.

## Paket başlığı biçimi

Her taşıma segmenti 20 baytlık sabit big-endian başlık ve en fazla 512 baytlık yükten oluşur.

| Bayt | Alan | Boyut | Açıklama |
| --- | --- | --- | --- |
| 0 | version | 1 bayt | Protokol sürümü, sabit 1 |
| 1 | packet_type | 1 bayt | DATA için 1, ACK için 2 |
| 2-3 | src_endpoint_id | 2 bayt | Kaynak uç nokta ID, 1..65535 |
| 4-5 | dst_endpoint_id | 2 bayt | Hedef uç nokta ID, 1..65535 |
| 6-7 | session_id | 2 bayt | Oturum ID, 0..65535 |
| 8-9 | seq_num | 2 bayt | Sıra numarası; ACK paketinde 0 |
| 10-11 | ack_num | 2 bayt | Onay numarası; DATA paketinde 0 |
| 12-13 | payload_length | 2 bayt | Bayt cinsinden yük uzunluğu, 0..512; ACK paketinde 0 |
| 14-15 | reserved | 2 bayt | Hizalama alanı, sabit 0 |
| 16-19 | checksum | 4 bayt | Sıfırlanmış checksum alanı ile başlık ve yük üzerinde CRC-32 |

CRC-32 doğrulamasından geçemeyen paketler düşürülür ve [REJECT] olarak yazılır. İki yön de seq = 0 ile bağımsız Stop-and-Wait ARQ çalıştırır; varsayılan zaman aşımı 2.0s, yeniden deneme sayısı 3 olur.

## Gereksinimler

Python 3.10 veya üstü gerekir; kod Python 3.13.5 üzerinde test edildi. Dış kütüphane kullanılmaz, yalnız Python standart kütüphanesi yeterlidir.

Ham IPv4 soketleri Windows'ta Yönetici olarak açılmış PowerShell, Linux'ta root veya CAP_NET_RAW yetkisi ister. Loopback trafiğini Wireshark ile izlemek için Npcap loopback yakalama açık olmalıdır.

## Sohbeti çalıştırma

Proje dizininde iki ayrı Yönetici PowerShell penceresi açın. Linux kullanıyorsanız iki root kabuğu yeterlidir.

Birinci terminalde sunucuyu başlatın:

```powershell
python server.py
```

İkinci terminalde istemciyi başlatın:

```powershell
python client.py
```

İki taraf da ACTIVE durumuna geçtiğinde mesajınızı yazıp Enter'a basın. BYE gönderip iki süreci kapatmak için /quit yazın.

| Parametre | Sunucu varsayılanı | İstemci varsayılanı |
| --- | --- | --- |
| --local-ip | 127.0.0.1 | 127.0.0.1 |
| --peer-ip | 127.0.0.1 | 127.0.0.1 |
| --local-id | 1 | 2 |
| --peer-id | 2 | 1 |
| --session-id | 1 | 1 |
| --name | Server | Client |
| --timeout | 2.0 | 2.0 |
| --retries | 3 | 3 |

Tüm seçenekleri görmek için python server.py --help veya python client.py --help çalıştırabilirsiniz.

Aşağıdaki ekran görüntüsü, ham IPv4 protokol 253 üzerinde HELLO el sıkışmasını, karşılıklı mesajlaşmayı ve /quit ile kapanışı gösteriyor:

![Sunucu ve istemci canlı ham IPv4 sohbet oturumu](screenshots/live-chat-session.png)

## Hata simülasyonu ve Wireshark doğrulaması

İki komut da paket kaybı ve bozulmayı elle denemek için --log-file ile 1 tabanlı hata bayraklarını kabul eder: --drop-data, --drop-ack, --corrupt-data, --corrupt-ack, --drop-all-data ve --drop-all-ack. İstemciyi --drop-data 2 ile başlatmak ilk sohbet paketini düşürür, zaman aşımı ve yeniden gönderimi tetikler; birinci DATA paketi HELLO el sıkışmasıdır.

```powershell
python client.py --drop-data 2
```

İstemciyi --corrupt-data 2 ile başlatmak ilgili paketin son baytını ters çevirir. Alıcı CRC-32 hatası verip paketi reddeder ve yeniden gönderimi bekler.

Düşen bir DATA paketinde örnek günlük çıktısı:

```text
INFO [SEND] ep=2->1 DATA seq=1 len=64 attempt=1/4
INFO [FAULT] DROPPED outgoing DATA(seq=1, len=84) (DATA #2)
WARNING [TIMEOUT] ep=2 no valid ACK for seq=1 (attempt 1/4)
WARNING [RETRANSMIT] ep=2->1 DATA seq=1 len=64 attempt=2/4
INFO [DATA OK] ep=1 accepted seq=1 len=64
INFO [SEND ACK] ep=1->2 ack=1
INFO [ACK OK] ep=2 received ACK=1
INFO [SEND OK] ep=2 DATA seq=1 acked on attempt 2/4
```

Wireshark'ta loopback arayüzü ip.proto == 253 filtresiyle izlendiğinde TCP veya UDP başlığı olmadan 20 baytlık taşıma başlığı ve JSON yükünü taşıyan ham IPv4 paketleri görünür:

![Wireshark IPv4 protokol 253 yakalaması](screenshots/wireshark-proto253.png)
