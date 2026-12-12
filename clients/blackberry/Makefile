# QuackBerry - J2ME MIDlet transport client.
# There is no BlackBerry JDE in CI, so "test" runs the javac typecheck
# against the minimal CLDC stubs in test/stubs (build.sh exits 0
# gracefully when javac is absent).
all: test

test:
	@./build.sh

clean:
	rm -rf build

.PHONY: all test clean
