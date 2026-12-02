%global srcname argo_scg

Name:           argo-scg
Version:        0.75.0
Release:        1%{?dist}
Summary:        ARGO Sensu configuration manager
License:        Apache-2.0
URL:            https://github.com/ARGOeu/argo-scg
Source0:        %{srcname}-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  python3-devel
BuildRequires:  python3-build
BuildRequires:  python3-installer
BuildRequires:  python3-pip
BuildRequires:  python3-requests
BuildRequires:  python3-rpm-generators
BuildRequires:  python3-toml
Requires:       python3-requests = 2.25.1

%description
ARGO-SCG configures Sensu checks, entities, and namespaces using topology and
metric profiles from ARGO WebAPI and metric configurations from ARGO POEM.
It also prepares Sensu event output for ARGO AMS Publisher.

%prep
%setup -q -n %{srcname}-%{version}

# Build only the library through pyproject.toml. RPM installs the original
# executable files directly instead of Python console entry points. This edits
# only the extracted RPM build tree, leaving upstream wheel packaging intact.
# Rewrite original pyproject.toml remove project.scripts table.
# Rough, will be smoothed out in future versions.
# -vrdel
%{python3} - <<'PY'
from pathlib import Path
import toml

path = Path("pyproject.toml")
metadata = toml.loads(path.read_text())
metadata["project"].pop("scripts", None)
metadata["tool"]["setuptools"]["packages"] = ["argo_scg"]
metadata["tool"]["setuptools"]["package-dir"] = {"argo_scg": "modules/"}
path.write_text(toml.dumps(metadata))
PY

%build
# Rocky 9 ships setuptools 53, which cannot consume this project's PEP 621
# metadata. PEP 517 isolation installs the backend declared by pyproject.toml
# without replacing the system setuptools.
# Rough, will be smoothed out in future Python 3.12 based versions.
# -vrdel
export BUILD_VER=%{version}
%{python3} -m build --wheel --outdir rpm-wheel

%install
%{python3} -m installer --prefix=%{_prefix} --destdir=%{buildroot} rpm-wheel/*.whl

# Relocate the wheel's data-files to the historical RPM configuration path.
# Build metadata files are not needed in the installed runtime package.
rm -f %{buildroot}%{_prefix}/etc/scg.conf
rmdir %{buildroot}%{_prefix}/etc
rm -f %{buildroot}%{_prefix}/pyproject.toml %{buildroot}%{_prefix}/poetry.lock
install -Dpm 0644 config/scg.conf %{buildroot}%{_sysconfdir}/%{name}/scg.conf
install -dm 0755 %{buildroot}%{_localstatedir}/log/%{name}

install -dm 0755 %{buildroot}%{_bindir}
for script in scg-ack.py scg-reload.py scg-run-check sensu-events sensu2publisher.py; do
    install -pm 0755 "exec/$script" "%{buildroot}%{_bindir}/$script"
done

%check
test ! -d %{buildroot}%{python3_sitelib}/argo_scg/exec
for script in scg-ack.py scg-reload.py scg-run-check sensu-events; do
    test ! -L "%{buildroot}%{_bindir}/$script"
    PYTHONPATH=%{buildroot}%{python3_sitelib} "%{buildroot}%{_bindir}/$script" --help
done

%files
%license LICENSE
%doc README.md
%dir %{_sysconfdir}/%{name}
%config(noreplace) %{_sysconfdir}/%{name}/scg.conf
%{python3_sitelib}/argo_scg/
%{python3_sitelib}/argo_scg-%{version}.dist-info/
%{_bindir}/scg-reload.py
%{_bindir}/scg-ack.py
%{_bindir}/scg-run-check
%{_bindir}/sensu-events
%{_bindir}/sensu2publisher.py
%attr(0755,root,root) %dir %{_localstatedir}/log/%{name}
