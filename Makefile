# Runs the demo. Generated files go in out/, which Git ignores.
PYTHON ?= python3
ID     ?= XY12345
OUT    := out

.PHONY: all alice bob dh auth bonus clean

all: auth

$(OUT):
	mkdir -p $(OUT)

alice: | $(OUT)
	cd $(OUT) && $(PYTHON) ../src/rsa.py $(ID) --name alice

bob: | $(OUT)
	cd $(OUT) && $(PYTHON) ../src/rsa.py $(ID) --name bob

dh: | $(OUT)
	cd $(OUT) && $(PYTHON) ../src/dh.py $(ID)

auth: alice bob dh
	cd $(OUT) && $(PYTHON) ../src/auth_dh.py

bonus: | $(OUT)
	cd $(OUT) && $(PYTHON) ../src/dh.py $(ID) --digits 51 --root-floor 99 --out dh_bonus.json

clean:
	rm -rf $(OUT) src/__pycache__
