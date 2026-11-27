SPECFILE=argo_scg.spec
PKGVERSION=$(shell grep -s '^Version:' $(SPECFILE) | sed -e 's/Version: *//')
SDISTFILE=argo_scg-${PKGVERSION}.tar.gz

srpm: sdist
	rpmbuild -ts --define='dist .el9' ${SDISTFILE}

rpm: sdist
	rpmbuild -ta ${SDISTFILE}

wheel-prod: clean
	poetry install --no-root --with devel; \
	poetry run python3 -m build -w

sdist: clean
	poetry install --no-root --with devel; \
	BUILD_VER=${PKGVERSION} poetry run python3 -m build -s
	mv -f dist/*.tar.gz .

wheel-devel: clean
	# needed in pyproject.toml projects.scripts
	ln -s ${PWD}/exec/scg-ack.py ${PWD}/exec/scg_ack.py
	ln -s ${PWD}/exec/scg-reload.py ${PWD}/exec/scg_reload.py
	ln -s ${PWD}/exec/scg-run-check ${PWD}/exec/scg_run_check.py
	ln -s ${PWD}/exec/sensu-events ${PWD}/exec/sensu_events.py
	@if [ -z "$$BUILD_VER" ]; then \
        export BUILD_VER=$$(grep "VERSION.=" version.py \
			| awk '{print $$3}' \
			| sed 's/\"//g')".dev"$$(date +%Y%m%d); \
		[ -z "$$BUILD_CANDIDATE" ] && \
		export BUILD_VER=$$BUILD_VER"01" || \
		export BUILD_VER=$$BUILD_VER$$BUILD_CANDIDATE; \
    fi; \
	echo "Version $$BUILD_VER"; \
	poetry install --no-root --with devel; \
    poetry run python3 -m build -w
	mv -f dist/*.whl .
	find exec/ -type l -exec rm -rf {} \;

test:
	poetry run pytest -v

clean:
	rm -rf ${SDISTFILE}
	rm -f MANIFEST
	rm -rf dist
	rm -rf argo_scg.egg-info/
	rm -rf **/*.pyc
	rm -rf **/*.pyo
	rm -rf dist build
	rm -rf __pycache__/
	rm -rf **/*__pycache__*
	find exec/ -type l -exec rm -rf {} \;
