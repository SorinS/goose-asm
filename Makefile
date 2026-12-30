# goose-asm Makefile
# The tests, the differential tests and the benchmark against nasm, the
# goose-asm program, and the regression baseline.

# ------------------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------------------

ROOT    := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BIN     ?= $(ROOT)/bin

# The compiler: GOOSE, else goose on PATH, else ../goose.git/build/goose.
GOOSE   ?= $(or $(shell command -v goose 2>/dev/null),$(abspath $(ROOT)/../goose.git/build/goose))
export GOOSE

# The tests that need nothing but goose, and the optimization levels and
# checks each runs under (--debug: overflow, range and bounds checks).
TESTS   := table units regression fastpath
MODES   ?= -O0 -O2 --debug

# Every program with a main, for check.
CHECKED := $(shell cd $(ROOT) && grep -l '^fn main' test/*.goose tools/*.goose examples/*.goose scripts/bench/*.goose 2>/dev/null)

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

# Print a message in bold (no commas in it: $(call) splits there)
define echo
	@printf "\033[1m>> %s\033[0m\n" $(1)
endef

# ------------------------------------------------------------------------------
# Default target
# ------------------------------------------------------------------------------

.PHONY: help
help: ## Show this help message
	@grep -E '^[a-zA-Z0-9_%-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'
	@echo
	@echo "  The compiler is $(GOOSE); programs go to $(BIN)."

# ------------------------------------------------------------------------------
# Build
# ------------------------------------------------------------------------------

.PHONY: build
build: $(BIN)/goose-asm ## Build goose-asm into BIN

$(BIN)/goose-asm: tools/goose-asm.goose $(wildcard $(ROOT)/*.goose)
	$(call echo,"Building goose-asm")
	@mkdir -p $(BIN)
	$(GOOSE) build -o $@ $(ROOT)/tools/goose-asm.goose

# ------------------------------------------------------------------------------
# Checks
# ------------------------------------------------------------------------------

.PHONY: check
check: ## Type-check every test, tool, example and the benchmark
	$(call echo,"Type-checking $(words $(CHECKED)) programs")
	@cd $(ROOT) && fail=0; for f in $(CHECKED); do \
		if out=$$($(GOOSE) check $$f 2>&1); then echo "  ok    $$f"; \
		else echo "  FAIL  $$f"; echo "$$out" | grep -v warning; fail=1; fi; \
	done; exit $$fail

.PHONY: fmt
fmt: ## Rewrite the .goose files in goose format's layout
	$(call echo,"Formatting")
	cd $(ROOT) && $(GOOSE) format $(wildcard *.goose) test tools examples scripts

.PHONY: fmt-check
fmt-check: ## List the .goose files goose format would change
	$(call echo,"Checking formatting")
	cd $(ROOT) && $(GOOSE) format --check $(wildcard *.goose) test tools examples scripts

# ------------------------------------------------------------------------------
# Tests
# ------------------------------------------------------------------------------

.PHONY: test
test: ## Run the tests (MODES) and the example; no nasm needed
	$(call echo,"Running the tests: $(TESTS) under $(MODES)")
	@cd $(ROOT) && fail=0; for t in $(TESTS); do for m in $(MODES); do \
		if out=$$($(GOOSE) run $$m test/$$t.goose 2>&1); then \
			printf "  ok    %-10s %-8s %s\n" $$t $$m "$$(echo "$$out" | grep -av '^ok ' | tail -1)"; \
		else printf "  FAIL  %-10s %s\n" $$t $$m; echo "$$out" | grep -av '^ok ' | tail -40; fail=1; fi; \
	done; done; \
	if out=$$($(GOOSE) run examples/hello.goose 2>&1); then echo "  ok    examples/hello"; \
	else echo "  FAIL  examples/hello"; echo "$$out" | tail -20; fail=1; fi; \
	exit $$fail

.PHONY: test-native
test-native: ## Build the tests with the C compiler (GOOSE_CC) and run them
	$(call echo,"Building and running the tests natively")
	@mkdir -p $(ROOT)/build/test
	@cd $(ROOT) && fail=0; for t in $(TESTS); do \
		if $(GOOSE) build -o build/test/$$t test/$$t.goose >/dev/null 2>&1 && out=$$(build/test/$$t 2>&1); then \
			printf "  ok    %-10s %s\n" $$t "$$(echo "$$out" | grep -av '^ok ' | tail -1)"; \
		else printf "  FAIL  %s\n" $$t; echo "$$out" | grep -av '^ok ' | tail -40; fail=1; fi; \
	done; exit $$fail

.PHONY: difftest
difftest: ## Against nasm: the differential tests, the coverage sweep, the whole corpus (NASM=path; REPORT=file; OBJECTS=1: the corpus and its objects only)
	$(call echo,"Differential tests against nasm")
	cd $(ROOT) && $(GOOSE) run test/difftest.goose -- $(if $(NASM),--nasm $(NASM)) $(if $(REPORT),--report $(REPORT)) $(if $(OBJECTS),--objects)

# ------------------------------------------------------------------------------
# Speed
# ------------------------------------------------------------------------------

# goose-asm's command against nasm -f bin, end to end, and its library call
# (scripts/bench/bench.goose): BENCH_BLOCKS sizes, BENCH_RUNS runs each.
BENCH_BLOCKS ?= 0,500,2000
BENCH_RUNS   ?= 5

.PHONY: bench
bench: build ## Time goose-asm against nasm -f bin on generated programs (NASM=path), and assemble_program
	$(call echo,"Benchmark against nasm")
	@mkdir -p $(ROOT)/build/bench
	@cd $(ROOT) && $(GOOSE) build -O2 -o build/bench/bench scripts/bench/bench.goose >/dev/null
	@cd $(ROOT) && build/bench/bench --goose-asm $(BIN)/goose-asm --runs $(BENCH_RUNS) --blocks $(BENCH_BLOCKS) $(if $(NASM),--nasm $(NASM))

# The single-line calls (scripts/bench/lines.goose): assemble_mode,
# assemble_line and assemble_line_with, in this process, per line.
.PHONY: bench-lines
bench-lines: ## Time the single-line calls: assemble_mode, assemble_line, assemble_line_with
	$(call echo,"The single-line calls")
	@mkdir -p $(ROOT)/build/bench
	@cd $(ROOT) && $(GOOSE) build -O2 -o build/bench/lines scripts/bench/lines.goose >/dev/null
	@cd $(ROOT) && build/bench/lines

# The ELF examples (examples/elf): assembled with goose-asm -f elf64, linked
# with CC and LINKFLAGS (such as -fuse-ld=lld) and run. Linux x86-64 only.
.PHONY: example-elf
example-elf: build ## Assemble, link (CC, LINKFLAGS) and run examples/elf: Linux x86-64
	$(call echo,"examples/elf with $(CC) $(LINKFLAGS)")
	@sh $(ROOT)/examples/elf/run.sh $(BIN)/goose-asm $(CC) $(LINKFLAGS)

# The Mach-O examples (examples/macho): assembled with goose-asm -f macho64
# --gprefix _ (and with -g, and with --cfi), linked with CC -arch x86_64 and
# run: macOS, natively on an Intel Mac, under Rosetta on Apple silicon.
.PHONY: example-macho
example-macho: build ## Assemble, link (CC -arch x86_64) and run examples/macho: macOS (Intel, or Rosetta)
	$(call echo,"examples/macho with $(CC) -arch x86_64")
	@sh $(ROOT)/examples/macho/run.sh $(BIN)/goose-asm $(CC)

# The Windows examples (examples/win): assembled with goose-asm -f win64 and
# -f win32 and linked into PE executables with lld-link (LLD_LINK) against
# kernel32 import libraries llvm-dlltool makes (DLLTOOL). Running them needs
# Windows.
.PHONY: example-win
example-win: build ## Assemble and link examples/win into PE executables (lld-link)
	$(call echo,"examples/win with lld-link")
	@sh $(ROOT)/examples/win/build.sh $(BIN)/goose-asm $(ROOT)/build/examples-win

# ------------------------------------------------------------------------------
# The disassembler
# ------------------------------------------------------------------------------

# Its test runs with the others (test/disasm.goose: the sweep assembled,
# disassembled and assembled again); goose-ndisasm is built with goose-asm.
TESTS += disasm

build: $(BIN)/goose-ndisasm

$(BIN)/goose-ndisasm: tools/goose-ndisasm.goose $(wildcard $(ROOT)/*.goose)
	$(call echo,"Building goose-ndisasm")
	@mkdir -p $(BIN)
	$(GOOSE) build -o $@ $(ROOT)/tools/goose-ndisasm.goose

# Against nasm's ndisasm (test/ndisasm.goose: each difference classed),
# and llvm-mc's and GNU objdump's names (test/identity.goose, a sample).
.PHONY: difftest-disasm
difftest-disasm: ## The disassembler against ndisasm (NDISASM=path; REPORT=file); with LLVM_MC or OBJDUMP=path, their names too
	$(call echo,"The disassembler against ndisasm")
	cd $(ROOT) && $(GOOSE) run -O2 test/ndisasm.goose -- $(if $(NDISASM),--ndisasm $(NDISASM)) $(if $(REPORT),--report $(REPORT))
	$(if $(or $(LLVM_MC),$(OBJDUMP)),cd $(ROOT) && $(GOOSE) run -O2 test/identity.goose -- $(if $(LLVM_MC),--llvm-mc $(LLVM_MC)) $(if $(OBJDUMP),--objdump $(OBJDUMP)))

# goose-ndisasm against ndisasm, as commands, on a file of code
# (DISASM_FILE; by default bench.goose's program of everyday x86-64
# instructions, assembled), and the library's disassembly_text.
.PHONY: bench-disasm
bench-disasm: build ## The disassembler's speed against ndisasm (NDISASM=path, DISASM_FILE=file)
	$(call echo,"The disassembler against ndisasm")
	@mkdir -p $(ROOT)/build/bench
	@cd $(ROOT) && $(GOOSE) build -O2 -o build/bench/disasm scripts/bench/disasm.goose >/dev/null
	@cd $(ROOT) && build/bench/disasm --goose-ndisasm $(BIN)/goose-ndisasm --runs $(BENCH_RUNS) $(if $(NDISASM),--ndisasm $(NDISASM)) $(if $(DISASM_FILE),--file $(DISASM_FILE))

# ------------------------------------------------------------------------------
# Unwind information (--cfi)
# ------------------------------------------------------------------------------

# Unwinding through --cfi's .eh_frame on x86-64 Linux (test/cfi/run.sh):
# glibc's backtrace(), C++ exceptions and gdb at every instruction, against
# the same object without --cfi.
.PHONY: unwind-cfi
unwind-cfi: build ## Unwind through --cfi's .eh_frame: backtrace(), C++ exceptions, gdb (x86-64 Linux; CC, CXX, GDB)
	$(call echo,"Unwinding through --cfi's unwind information")
	@cd $(ROOT) && sh test/cfi/run.sh $(BIN)/goose-asm build/cfi

# The same programs as Mach-O objects (test/cfi/run-macho.sh), linked for
# x86-64 on macOS: _Unwind_Backtrace and C++ exceptions through the asm
# frames, by the __TEXT,__eh_frame --cfi writes.
.PHONY: unwind-cfi-macho
unwind-cfi-macho: build ## Unwind through --cfi's __TEXT,__eh_frame: _Unwind_Backtrace, C++ exceptions (macOS: Intel, or Rosetta; CC, CXX)
	$(call echo,"Unwinding through --cfi's unwind information in Mach-O")
	@cd $(ROOT) && sh test/cfi/run-macho.sh $(BIN)/goose-asm build/cfi-macho

# ------------------------------------------------------------------------------
# The regression baseline
# ------------------------------------------------------------------------------

# The regression baseline, rewritten from goose-asm's own results: after a
# change that means to alter them, read the diff before committing it.
.PHONY: baseline
baseline: ## Rewrite test/fixtures/expected.txt and insns.exp from goose-asm's results
	$(call echo,"Rewriting the regression baseline")
	cd $(ROOT) && $(GOOSE) run test/regression.goose -- --update
	cd $(ROOT) && $(GOOSE) run test/table.goose -- --update | grep -a 'rewrote'

# ------------------------------------------------------------------------------
# Clean
# ------------------------------------------------------------------------------

.PHONY: clean
clean: ## Remove bin and build
	rm -rf $(BIN) $(ROOT)/build

# ------------------------------------------------------------------------------
# AArch64 (arm64.goose, arm64/, tools/goose-asm-arm64.goose)
# ------------------------------------------------------------------------------

# The AArch64 half's tests need nothing but goose: make test and make build
# take them in.
test: test-arm64
build: $(BIN)/goose-asm-arm64

.PHONY: build-arm64
build-arm64: $(BIN)/goose-asm-arm64 ## Build goose-asm-arm64 into BIN

$(BIN)/goose-asm-arm64: tools/goose-asm-arm64.goose $(ROOT)/asm.goose $(ROOT)/arm64.goose $(wildcard $(ROOT)/arm64/*.goose)
	$(call echo,"Building goose-asm-arm64")
	@mkdir -p $(BIN)
	$(GOOSE) build -o $@ $(ROOT)/tools/goose-asm-arm64.goose

.PHONY: test-arm64
test-arm64: ## Run the AArch64 tests (MODES): units, the sweep's and the objects' baseline
	$(call echo,"Running the AArch64 tests under $(MODES)")
	@cd $(ROOT) && fail=0; for m in $(MODES); do \
		if out=$$($(GOOSE) run $$m test/arm64.goose 2>&1); then \
			printf "  ok    %-10s %-8s %s\n" arm64 $$m "$$(echo "$$out" | grep -av '^ok .*unit' | tail -1)"; \
		else printf "  FAIL  %-10s %s\n" arm64 $$m; echo "$$out" | tail -40; fail=1; fi; \
	done; exit $$fail

.PHONY: difftest-arm64
difftest-arm64: ## Against llvm-mc, GNU as and objdump (LLVM_MC, GAS, OBJDUMP; REPORT=file)
	$(call echo,"AArch64 differential tests")
	cd $(ROOT) && $(GOOSE) run test/arm64_difftest.goose -- $(if $(REPORT),--report $(REPORT))

# The Mach-O objects against Apple clang's assembler (test/arm64_macho.goose):
# each object case written again in Apple's syntax, the sections' bytes the
# same, the symbols and relocations meaning the same; the debug and unwind
# cases against llvm-mc likewise. macOS.
.PHONY: difftest-arm64-macho
difftest-arm64-macho: ## The Mach-O objects against Apple clang's assembler, the debug and unwind ones against llvm-mc (CLANG, LLVM_MC; REPORT=file): macOS
	$(call echo,"AArch64 Mach-O objects against clang and llvm-mc")
	cd $(ROOT) && $(GOOSE) run test/arm64_macho.goose -- $(if $(CLANG),--clang $(CLANG)) $(if $(LLVM_MC),--llvm-mc $(LLVM_MC)) $(if $(REPORT),--report $(REPORT))

.PHONY: baseline-arm64
baseline-arm64: ## Rewrite test/fixtures/arm64-expected.txt from goose-asm's results
	$(call echo,"Rewriting the AArch64 baseline")
	cd $(ROOT) && $(GOOSE) run test/arm64.goose -- --update

# examples/arm64: assembled with goose-asm-arm64 -f elf, linked with CC and
# run. Linux on AArch64.
.PHONY: example-arm64
example-arm64: build-arm64 ## Assemble, link (CC) and run examples/arm64: Linux on AArch64
	$(call echo,"examples/arm64 with $(CC) $(LINKFLAGS)")
	@sh $(ROOT)/examples/arm64/run.sh $(BIN)/goose-asm-arm64 $(CC) $(LINKFLAGS)

# The words goose-asm writes for the sweep, decoded by DeepMind's AArch64
# model (in Graken, GRAKEN: a checkout lake may build in) and compared with
# goose-asm's text. Needs elan.
GRAKEN ?= ../goose-graken.git

.PHONY: deepmind-arm64
deepmind-arm64: ## Decode the sweep's words with DeepMind's AArch64 model (GRAKEN=checkout; REPORT=file)
	$(call echo,"The sweep through DeepMind's decoder")
	@mkdir -p $(ROOT)/build
	sh $(ROOT)/tools/arm64-decode/build.sh $(GRAKEN) $(ROOT)/build/arm64_decode
	cd $(ROOT) && $(GOOSE) run test/arm64_deepmind.goose -- --decoder $(ROOT)/build/arm64_decode $(if $(REPORT),--report $(REPORT))

# examples/arm64 as Mach-O objects: assembled with goose-asm-arm64 -f macho
# --gprefix _, linked with CC and run (examples/arm64/run-macho.sh: hello,
# calls, and macho.s's Mach-O relocations). macOS on Apple silicon.
.PHONY: example-arm64-macho
example-arm64-macho: build-arm64 ## Assemble, link (CC) and run examples/arm64 as Mach-O objects: macOS on Apple silicon
	$(call echo,"examples/arm64 as Mach-O objects with $(CC)")
	@sh $(ROOT)/examples/arm64/run-macho.sh $(BIN)/goose-asm-arm64 $(CC)

# examples/arm64 without an AArch64 Linux: linked statically with GNU ld for
# bare metal (aarch64-elf-ld; CC compiles calls.c freestanding) beside a
# runtime by semihosting (examples/arm64/qemu-rt.s), and run on QEMU's virt
# machine (qemu-system-aarch64).
.PHONY: example-arm64-qemu
example-arm64-qemu: build-arm64 ## Link examples/arm64 for bare metal and run them on QEMU (aarch64-elf-gcc/-ld, qemu-system-aarch64)
	$(call echo,"examples/arm64 on QEMU's virt machine")
	@sh $(ROOT)/examples/arm64/qemu.sh $(BIN)/goose-asm-arm64

# The instructions run natively (test/native/run.sh): each test/native/*.s
# assembled as a Mach-O object, linked with its C harness (CC) and run.
# macOS on Apple silicon; elsewhere it says so and passes.
.PHONY: test-arm64-native
test-arm64-native: build-arm64 ## Run the instructions natively against C's results (CC): macOS on Apple silicon
	$(call echo,"The AArch64 instructions run natively")
	@sh $(ROOT)/test/native/run.sh $(BIN)/goose-asm-arm64 $(CC)

# Unwinding through goose-asm-arm64's Mach-O unwind information
# (test/cfi/arm64/run-macho.sh): function shapes with .cfi_* directives,
# with --cfi and with -g --cfi, linked with C and C++ and run natively:
# _Unwind_Backtrace and C++ exceptions through the asm frames. macOS on
# Apple silicon; elsewhere it says so and passes.
.PHONY: unwind-arm64-macho
unwind-arm64-macho: build-arm64 ## Unwind through the AArch64 Mach-O unwind information: _Unwind_Backtrace, C++ exceptions (CC, CXX): macOS on Apple silicon
	$(call echo,"Unwinding through the AArch64 Mach-O unwind information")
	@cd $(ROOT) && sh test/cfi/arm64/run-macho.sh $(BIN)/goose-asm-arm64 build/cfi-arm64
