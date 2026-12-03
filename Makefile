PYTHON ?= python3
XML2RFC ?= $(HOME)/.local/bin/xml2rfc

DRAFT = draft-sip-digest-auth-x25519-ristretto255-schnorr
REVISION := $(strip $(file <VERSION))
XML = $(DRAFT).xml
BUILD_XML = build/$(DRAFT)-$(REVISION).xml
TXT = RFC/$(DRAFT)-$(REVISION).txt
README = README.md
README_PRE = README.md.pre

.DEFAULT_GOAL := all
.PHONY: all clean check-vectors update-vectors text-path FORCE

text-path:
	@echo $(TXT)

check-vectors:
	$(PYTHON) scripts/vectors.py --selftest
	$(PYTHON) scripts/vectors.py --check-fixtures
	$(PYTHON) scripts/vectors.py --check $(XML)

update-vectors:
	$(PYTHON) scripts/vectors.py --emit
	$(PYTHON) scripts/vectors.py --write $(XML)

all: $(TXT) $(README)

# Re-evaluate the UTC date even if the sources have not changed since yesterday.
$(BUILD_XML): $(XML) VERSION Makefile FORCE
	@mkdir -p $(@D)
	@printf '%s\n' '$(REVISION)' | grep -Eq '^[0-9]{2}$$' || { echo "VERSION must contain two digits" >&2; exit 1; }
	$(PYTHON) scripts/stamp-draft.py $< $@ $(DRAFT)-$(REVISION)

$(TXT): $(BUILD_XML)
	mkdir -p RFC
	$(XML2RFC) --text --out $(TXT) $<

$(README): $(BUILD_XML) $(README_PRE) scripts/xml2gfm.py
	$(PYTHON) scripts/xml2gfm.py $< $(README) $(README_PRE)

clean:
	rm -f $(TXT) $(README) build/$(DRAFT)-*.xml
