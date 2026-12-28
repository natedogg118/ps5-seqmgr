#define SEQMGR_HOST_TEST 1
#include "../src/seqmgr.c"
#include <assert.h>
int sceKernelSendNotificationRequest(int a, notify_request_t *b, size_t c, int d) { return -1; }
int sceKernelLoadStartModule(const char *p, size_t n, const void *a, uint32_t f, void *b, int *c) {
    return -1;
}
int sceUserServiceGetForegroundUser(int *n) { return -1; }
int sceSystemServiceLaunchApp(const char *a, const char **b, void *p) { abort(); }
static int request(const char *raw) {
    int fds[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    size_t n = strlen(raw);
    assert(write(fds[0], raw, n) == (ssize_t)n);
    shutdown(fds[0], SHUT_WR);
    char buf[1024];
    Request req = {0};
    int rc = read_request(fds[1], buf, sizeof buf, &req);
    close(fds[0]);
    close(fds[1]);
    return rc;
}
static void *finish_mock(void *p) {
    finish_run("aborted", "cancelled");
    return NULL;
}
int main(void) {
    assert(!ensure_dir(DATA_DIR));
    Writer tiny = writer(4);
    append(&tiny, "1234");
    append(&tiny, "x");
    assert(tiny.bad && tiny.len == 0);
    free(tiny.data);
    char d[8];
    int value;
    assert(field("k=hello%21", "k", d, sizeof d) && !strcmp(d, "hello!"));
    assert(!field("k=%00", "k", d, sizeof d) && !field("k=%1", "k", d, sizeof d) &&
           !field("k=1&k=2", "k", d, sizeof d));
    assert(!number("2147483648", 0, INT_MAX, &value) && !number("1x", 0, 10, &value) &&
           !number("", 0, 10, &value));
    strcpy(csrf_token, "dummy");
    assert(request("GET / HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\r\n") == 0);
    assert(request("POST / HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\r\n") == 403);
    assert(request("GET / HTTP/1.1\r\nHost: other.test\r\n\r\n") == 403);
#define REQ                                                                                                \
    "POST / HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nOrigin: http://127.0.0.1:8787\r\nX-Seqmgr: dummy\r\n"
    assert(request(REQ "Content-Length: 3\r\n\r\na=b") == 0);
    assert(request(REQ "Content-Length: 4\r\n\r\na=b") == 400);
    assert(request(REQ "Content-Length: 3\r\nContent-Length: 3\r\n\r\na=b") == 400);
    assert(request(REQ "Transfer-Encoding: chunked\r\n\r\n") == 400);
    puts("PASS checked output, integers, forms, HTTP framing and request authorization");
    Snapshot ps;
    struct kinfo_proc k = {.ki_structsize = sizeof k, .ki_pid = 42, .ki_comm = "eboot.bin"};
    assert(!parse_snapshot(&ps, (unsigned char *)&k, sizeof k - 1));
    assert(parse_snapshot(&ps, (unsigned char *)&k, sizeof k) && *game_block(&ps) && *game_block(NULL));
    k.ki_structsize = 1;
    assert(!parse_snapshot(&ps, (unsigned char *)&k, sizeof k));
    k.ki_structsize = sizeof k;
    memset(k.ki_comm, 'X', sizeof k.ki_comm);
    assert(!parse_snapshot(&ps, (unsigned char *)&k, sizeof k));
    assert(!valid_tile("SEQM00001") && !valid_tile("SEQM00020") && valid_tile("SEQM00019"));
    assert(!valid_label("ü") && valid_label("CODE+1"));
    assert(!valid_tid("NPXS12345") && !valid_tid("SEQM00012") && valid_tid("PPSA12345"));
    puts("PASS malformed process data, game blocking and title/shortcut boundaries");
    mandatory_rules();
    Sequence q = {.id = "test", .name = "Test", .step_count = 1, .steps = {{"repo/neoenabler@1234", 0}}};
    assert(validate_plan(&q, NULL, true));
    q.steps[1] = q.steps[0];
    strcpy(q.steps[0].slot, "repo/ps-patch-system@1234");
    q.step_count++;
    assert(!validate_plan(&q, NULL, true));
    strcpy(q.steps[1].slot, "local/ps-patch-system");
    assert(validate_plan(&q, NULL, true));
    strcpy(q.steps[0].slot, "repo/shadowmountplus@1234");
    strcpy(q.steps[1].slot, "local/kraken-mount");
    assert(validate_plan(&q, NULL, true));
    strcpy(q.steps[0].slot, "local/elfldr");
    assert(validate_plan(&q, NULL, true));
    strcpy(q.steps[0].slot, "launch:PPSA12345");
    assert(validate_plan(&q, NULL, true));
    strcpy(q.steps[1].slot, "launch:PPSA12345");
    assert(validate_plan(&q, NULL, true));
    strcpy(q.steps[0].slot, "!60001");
    assert(validate_plan(&q, NULL, true));
    strcpy(q.steps[0].slot, "!2000");
    assert(!validate_plan(&q, NULL, true));
    Work w = {.q = q};
    assert(pending(&w, 0));
    w.q.step_count = 1;
    assert(!pending(&w, 0));
    assert(validate_plan(&w.q, NULL, true));
    assert(!edit_rule("/api/rule/add", "name=First&kind=req&keys=one,two"));
    assert(edit_rule("/api/rule/add", "name=Second&kind=req&keys=two,one"));
    assert(edit_rule("/api/rule/add", "name=Mutual&kind=mutex&keys=one,two"));
    assert(edit_rule("/api/rule/del", "idx=0"));
    assert(edit_rule("/api/rule/add", "name=Third&kind=req&keys=one,one"));
    assert(edit_rule("/api/rule/add", "name=Fourth&kind=req&keys=one,two,three"));
    status = (RunStatus){.busy = true, .id = 7, .state = "countdown"};
    assert(!request_abort(6) && request_abort(7) && !wait_run(1000, "waiting", "wait", 1));
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, finish_mock, NULL));
    pthread_join(thread, NULL);
    assert(!get_status().busy && !request_abort(7));
    Catalog demo = {.n = 2};
    strcpy(demo.p[0].slot, "local/demo");
    strcpy(demo.p[0].filename, "demo.elf");
    strcpy(demo.p[1].slot, "local/second");
    strcpy(demo.p[1].filename, "second.elf");
    strcpy(demo.p[0].hooks, "fg");
    strcpy(demo.p[1].hooks, "fg");
    q = (Sequence){.step_count = 2, .steps = {{"local/demo", 0}, {"local/second", 0}}};
    assert(validate_plan(&q, &demo, true));
    demo.p[1].hooks[0] = 0;
    assert(!validate_plan(&q, &demo, true));
    assert(runtime_guard(&q, &demo, NULL, 0));
    assert(!valid_file(&demo.p[0]));
    q = (Sequence){.step_count = 2, .steps = {{"local/ps-patch-system", 0}, {"local/neoenabler", 0}}};
    assert(!validate_plan(&q, NULL, true));
    q.steps[0] = q.steps[1];
    q.step_count = 1;
    assert(validate_plan(&q, NULL, true));
    assert(!elf_header((const uint8_t *)"prefix not an executable file"));
    char id1[48], id2[48];
    assert(!edit_sequence("/api/seq/create", "name=A", id1));
    assert(!edit_sequence("/api/seq/create", "name=B", id2));
    assert(strcmp(id1, id2));
    assert(edit_sequence("/api/seq/step/move", "idx=2147483647&dir=1", id1));
    assert(edit_sequence("/api/seq/step/add", "slot=local%2Felfldr&delay=0", id1));
    puts("PASS sequence rules, aliases, cycles, launch order, waits, stale abort and worker cleanup");
    for (int i = 0; i < MAX_SEQS; i++) {
        Sequence *t = &sequences[i];
        memset(t, 0, sizeof *t);
        snprintf(t->id, sizeof t->id, "seq-%043d", i);
        memset(t->name, 'A', 95);
        t->step_count = MAX_STEPS;
        for (int j = 0; j < MAX_STEPS; j++) {
            snprintf(t->steps[j].slot, 128, "local/%0121d", j);
            t->steps[j].delay_ms = 60000;
        }
    }
    sequence_count = MAX_SEQS;
    assert(!save_sequences());
    memset(sequences, 0, sizeof sequences);
    load_sequences();
    assert(config_ok && sequence_count == MAX_SEQS && sequences[23].step_count == 16 &&
           strlen(sequences[23].steps[15].slot) == 127);
    mandatory_rules();
    for (int i = BUILTINS; i < MAX_RULES; i++) {
        ConflictRule *r = &rules[i];
        *r = (ConflictRule){.key_count = MAX_RULE_KEYS};
        snprintf(r->name, sizeof r->name, "rule%059d", i);
        for (int j = 0; j < MAX_RULE_KEYS; j++)
            snprintf(r->keys[j], 48, "%047d", j);
    }
    rule_count = MAX_RULES;
    assert(!save_rules());
    load_rules();
    assert(config_ok && rule_count == MAX_RULES && rules[31].key_count == 12);
    current_boot_id = 1;
    boot_ok = true;
    for (int i = 0; i < MAX_BOOT_LOADED; i++) {
        char slot[128];
        snprintf(slot, sizeof slot, "local/%0121d", i);
        assert(!reserve_attempt(slot));
    }
    struct stat st;
    assert(!stat(BOOT_FILE, &st) && st.st_size > 8192);
    assert(reserve_attempt("local/more"));
    Writer json = writer(320 * 1024);
    assert(build_state_json(&json) && json.len > 32768);
    assert(!save_writer(&json, "state.json"));
    assert(write_file_atomic("missing/config", "abc", 3) < 0);
    assert(write_file_atomic(SEQ_FILE, "seq|bad", 7) == 0);
    load_sequences();
    assert(!config_ok);
    puts("PASS maximum sequence, rule, history and state sizes, save failure and corrupt input");
    uint8_t *png = NULL;
    size_t len = 0;
    assert(!build_labeled_tile_png("123456789abc", &png, &len));
    assert(len == 196947 && !write_file_atomic("tile.png", png, len));
    free(png);
    puts("PASS PNG size and nine-glyph bounds");
    return 0;
}
