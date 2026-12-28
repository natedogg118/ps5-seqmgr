/* No loaders, real services or console storage. Reuse the host suite's stubs. */
#define SEQMGR_TEST_LAN 1
#define main unit_test_main
#include "host.c"
#undef main

static unsigned port_number(int fd) {
    struct sockaddr_in local = {0};
    socklen_t size = sizeof local;
    assert(!getsockname(fd, (struct sockaddr *)&local, &size));
    assert(local.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    return ntohs(local.sin_port);
}
int main(void) {
    signal(SIGPIPE, SIG_IGN);
    int local = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(local >= 0 && !bind(local, (struct sockaddr *)&addr, sizeof addr) && !listen(local, 8));
    strcpy(csrf_token, "test-only");
    mandatory_rules();
    bool active = lan_start();
    printf("%u %u\n", port_number(local), active ? port_number(lan.listener) : 0);
    fflush(stdout);
    serve_clients(local);
    return 0;
}
