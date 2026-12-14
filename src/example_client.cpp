// Example compliant client: logs on, sends an order, cancels it and terminates.
// Useful as a smoke test of a running server and as a reference for the expected message flow.
#include <iostream>
#include <string>

#include "schema.h"
#include "test_client.h"

using namespace ilink3;

int main(int argc, char** argv) {
    std::string host = "127.0.0.1";
    uint16_t port = 10000;
    ClientCredentials c{"NRM", "TEST1", "NRMACCESSKEY00000001", "bm9ybWFsLXNjZW5hcmlvLXNlY3JldC1rZXktMDAwMQ"};
    uint16_t keepAlive = 5000;
    for (int i = 1; i + 1 < argc; i += 2) {
        std::string a = argv[i], v = argv[i + 1];
        if (a == "--host") host = v;
        else if (a == "--port") port = static_cast<uint16_t>(std::stoul(v));
        else if (a == "--session") c.session = v;
        else if (a == "--firm") c.firm = v;
        else if (a == "--access-key") c.accessKeyId = v;
        else if (a == "--secret") c.secretKey = v;
        else if (a == "--keepalive") keepAlive = static_cast<uint16_t>(std::stoul(v));
        else {
            std::cerr << "usage: " << argv[0]
                      << " [--host H] [--port P] [--session S] [--firm F] [--access-key K] [--secret B64] "
                         "[--keepalive MS]\n";
            return 2;
        }
    }

    TestClient client;
    if (!client.connect(host, port)) {
        std::cerr << "cannot connect to " << host << ":" << port << "\n";
        return 1;
    }
    const uint64_t uuid = TestClient::nowNanos() / 1000;  // microseconds since epoch: unique and increasing
    if (!client.logon(c, uuid, keepAlive)) {
        std::cerr << "logon failed\n";
        return 1;
    }
    std::cout << "established UUID " << uuid << "\n";

    client.sendRaw(encodeNewOrderSingle(TestClient::makeOrder(1, "ORD1")));
    auto ack = client.receiveUntil(tid::ExecutionReportNew, 2000);
    if (!ack) {
        std::cerr << "no ExecutionReportNew\n";
        return 1;
    }
    uint64_t orderId = MessageView(ack->data(), ack->size()).get<uint64_t>(100);
    std::cout << "order acknowledged, OrderID " << orderId << "\n";

    OrderCancelRequest cancel;
    cancel.orderId = orderId;
    cancel.partyDetailsListReqId = 1001;
    cancel.seqNum = 2;
    cancel.senderId = "TRADER1";
    cancel.clOrdId = "ORD1C";
    cancel.orderRequestId = 2;
    cancel.sendingTimeEpoch = TestClient::nowNanos();
    cancel.location = "US,IL";
    cancel.securityId = 12345;
    cancel.side = 1;
    client.sendRaw(encodeOrderCancelRequest(cancel));
    if (!client.receiveUntil(tid::ExecutionReportCancel, 2000)) {
        std::cerr << "no ExecutionReportCancel\n";
        return 1;
    }
    std::cout << "order cancelled\n";

    client.sendTerminate(uuid);
    if (!client.receiveUntil(tid::Terminate, 2000)) {
        std::cerr << "no Terminate response\n";
        return 1;
    }
    std::cout << "terminated cleanly\n";
    return 0;
}
