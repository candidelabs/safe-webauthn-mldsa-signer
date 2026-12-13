# The Python reference signer of the ML-DSA verifier (lib/ETHDILITHIUM/pythonref), which the tests sign with.
PYTHONREF = lib/ETHDILITHIUM/pythonref

.PHONY: install install-signer test bench

install: install-signer
	git submodule update --init --recursive

# Creates $(PYTHONREF)/myenv, which the submodule ignores. Another Python can be given to the tests in MLDSA_PYTHON.
install-signer:
	$(MAKE) -C $(PYTHONREF) install

test:
	forge test

bench:
	forge test --match-test Gas -vv
