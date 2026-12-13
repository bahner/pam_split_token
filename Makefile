# Variables
CC ?= cc
TARGET = pam_split_token.so
OBJS = pam_split_token.o

# Build a hardened PAM module. -Werror keeps known warnings out of the build.
CFLAGS ?= -O2 -fPIC -Wall -Wextra -Werror \
          -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
          -fstack-clash-protection
LDFLAGS ?= -shared -Wl,-z,relro,-z,now,-z,noexecstack
LIBS = -lpam

# Default target
all: $(TARGET)

# Compile the object file
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# Link the shared library
$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(LIBS)

# Run the regression test suite. Requires Linux-PAM development headers and a
# Linux-PAM with pam_start_confdir() (1.5 or newer).
test:
	sh tests/run-tests.sh

# Same tests built with AddressSanitizer/LeakSanitizer.
test-asan:
	SANITIZE=address sh tests/run-tests.sh

# Clean up the build files
clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all test test-asan clean
