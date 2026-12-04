<<<<<<< HEAD
# NetShield – Java Socket Programming project

Compile (JDK 17+):   javac -d out src/netshield/*.java
Start server:        java -cp out netshield.MainServer
Test client:         java -cp out netshield.NetShieldClient 127.0.0.1 5050 client01 hello "run CMD_EXEC now"
                     (prefix an argument with RAW: to send it unchanged, e.g. RAW:garbage)
Automated tests:     java -cp out netshield.TestRunner      (server must be running)

Rules: NS-01 malformed, NS-02 oversized, NS-03 suspicious keyword,
       NS-04 >=5 invalid requests / 10 s, NS-05 >20 requests / 10 s.
results/ and demo_output/ hold the raw output used in the report.
=======
# NetShield-Real-Time-Malicious-Packet-Detection-and-Client-Server-Alert-system
NetShield is a Java-based real-time malicious packet detection system using socket programming. It enables client-server communication, detects suspicious messages, prevents invalid requests and rate-limit violations, and generates security alerts. It also provides a live dashboard for monitoring network activity, threat analysis, and event logs.
>>>>>>> 98820dac73f2855fd0d6f94abb512ba139b985d1
