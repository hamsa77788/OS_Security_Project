CC      := gcc
CFLAGS  := -Wall -Wextra -Werror -O2 -g
LDFLAGS := -lseccomp -lapparmor

DAEMON_SRCS := confined_d.c confine.c probes.c
TEST_SRCS   := harness/run_tests.c probes.c
EXTRA_SRC   := tests/extra_probes.c
BONUS_SRC   := tests/bonus_break_probe.c

.PHONY: all test clean

all: confined_d run_tests tests/extra_probes tests/bonus_break_probe

confined_d: $(DAEMON_SRCS) common.h confine.h probes.h
	$(CC) $(CFLAGS) -o $@ $(DAEMON_SRCS) $(LDFLAGS)

run_tests: $(TEST_SRCS) probes.h
	$(CC) $(CFLAGS) -o $@ $(TEST_SRCS)

tests/extra_probes: $(EXTRA_SRC)
	$(CC) $(CFLAGS) -o $@ $(EXTRA_SRC) $(LDFLAGS)

tests/bonus_break_probe: $(BONUS_SRC)
	$(CC) $(CFLAGS) -o $@ $(BONUS_SRC) $(LDFLAGS)

test: all
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "Please run 'sudo make test' as root"; \
		exit 1; \
	fi
	apparmor_parser -r -W policy/usr.local.bin.confined_d
	./run_tests
	./tests/extra_probes
	./tests/bonus_break_probe

clean:
	rm -f confined_d run_tests *.o tests/extra_probes tests/bonus_break_probe
