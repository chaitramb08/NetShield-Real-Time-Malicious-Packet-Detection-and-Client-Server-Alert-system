# NetShield – Java Socket Programming project

Compile (JDK 17+):   javac -d out src/netshield/*.java
Start server:        java -cp out netshield.MainServer
Test client:         java -cp out netshield.NetShieldClient 127.0.0.1 5050 client01 hello "run CMD_EXEC now"
                     (prefix an argument with RAW: to send it unchanged, e.g. RAW:garbage)
Automated tests:     java -cp out netshield.TestRunner      (server must be running)

Rules: NS-01 malformed, NS-02 oversized, NS-03 suspicious keyword,
       NS-04 >=5 invalid requests / 10 s, NS-05 >20 requests / 10 s.
results/ and demo_output/ hold the raw output used in the report.
