%global name uFastAuthD3
%global version 3.0.0
%global build_timestamp %{lua: print(os.date("%Y%m%d"))}

Name:           %{name}
Version:        %{version}
Release:        %{build_timestamp}.git%{?dist}
Summary:        Unmanarc Fast Authentication Daemon 3
License:        SSPLv1
URL:            https://github.com/unmanarc/uFastAuthD3
Source0:        %{url}/archive/main.tar.gz#/%{name}-%{version}-%{build_timestamp}.tar.gz

BuildRequires:  cmake >= 3.15
BuildRequires:  gcc-c++ >= 8
BuildRequires:  pkgconfig
BuildRequires:  systemd-rpm-macros
BuildRequires:  libMantids30-devel >= 3.0.0
BuildRequires:  libMantids30-sqlite >= 3.0.0
BuildRequires:  sqlite-devel
BuildRequires:  openssl-devel
BuildRequires:  boost-devel
%if 0%{?rhel} == 8
BuildRequires:  boost1.78-devel
%endif
%if 0%{?fedora}
BuildRequires:  boost-json-devel
%endif
Requires:       libMantids30 >= 3.0.0
Requires:       libMantids30-sqlite >= 3.0.0
%{?systemd_requires}

%description
Authentication and authorization server for applications using libMantids30.

%package apisync
Summary:        uFastAuthD3 application synchronization client library
Requires:       libMantids30 >= 3.0.0

%description apisync
Shared C++17 client for synchronizing application scopes, roles, activities,
icons and logos, and retrieving JWT configuration and validation keys. Includes
a JWT configuration overlay selecting local keys or APISync validation.
This package can be installed without the authentication daemon.

%package apisync-devel
Summary:        Development files for the uFastAuthD3 synchronization client
Requires:       %{name}-apisync%{?_isa} = %{version}-%{release}
Requires:       libMantids30-devel >= 3.0.0
Requires:       boost-devel
%if 0%{?rhel} == 8
Requires:       boost1.78-devel
%endif
%if 0%{?fedora}
Requires:       boost-json-devel
%endif

%description apisync-devel
Public headers, linker symlink and pkg-config metadata for building applications
with the uFastAuthD3 APISync client library.

%prep
%autosetup -n %{name}-main

%build
cmake -S . -B build \
    -DCMAKE_INSTALL_PREFIX:PATH=%{_prefix} \
    -DCMAKE_INSTALL_LIBDIR:PATH=%{_libdir} \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build --parallel %{?_smp_build_ncpus}

%install
DESTDIR=%{buildroot} cmake --install build
install -d -m 0700 %{buildroot}%{_localstatedir}/lib/ufastauthd3
install -d %{buildroot}%{_localstatedir}/www %{buildroot}%{_sysconfdir}/ufastauthd3
cp -a var/www/ufastauthd3 %{buildroot}%{_localstatedir}/www/
# Do not distribute developer JWT keys or private TLS material.
install -m 0600 etc/ufastauthd3/*.conf %{buildroot}%{_sysconfdir}/ufastauthd3/
install -D -m 0644 usr/lib/systemd/system/ufastauthd3.service \
    %{buildroot}%{_unitdir}/ufastauthd3.service

%files
%license LICENSE
%{_bindir}/uFastAuthD3
%dir %{_sysconfdir}/ufastauthd3
%config(noreplace) %{_sysconfdir}/ufastauthd3/*.conf
%{_localstatedir}/www/ufastauthd3
%dir %{_localstatedir}/lib/ufastauthd3
%{_unitdir}/ufastauthd3.service

%files apisync
%license LICENSE
%{_libdir}/libuFastAuthD3_APISync.so.3*

%files apisync-devel
%doc docs/APPLICATION-BRANDING.md docs/APISYNC.md
%{_includedir}/uFastAuthD3
%{_libdir}/libuFastAuthD3_APISync.so
%{_libdir}/pkgconfig/uFastAuthD3_APISync.pc

%post
%systemd_post ufastauthd3.service

%preun
%systemd_preun ufastauthd3.service

%postun
%systemd_postun_with_restart ufastauthd3.service

%changelog
