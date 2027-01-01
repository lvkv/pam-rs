#!/bin/sh
#
# Build pamtester from source and install it to /usr/local, as Homebrew doesn't
# package it.

set -eux

version=0.1.2
sha256=83633d0e8a4f35810456d9d52261c8ae0beb9148276847cae8963505240fb2d5

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"

curl -fsSL --retry 3 -o pamtester.tar.gz \
    "https://downloads.sourceforge.net/project/pamtester/pamtester/$version/pamtester-$version.tar.gz"
echo "$sha256  pamtester.tar.gz" | shasum -a 256 -c -
tar -xzf pamtester.tar.gz
cd "pamtester-$version"

# This release dates from 2005, so configure needs some help:
#
# - It fails to recognize arm64 Macs. The build type is only a label: the
#   compiler still targets the native architecture.
# - Its check for the standard C headers fails with current versions of Xcode,
#   without which the code doesn't include <stdio.h>.
./configure \
    --build=x86_64-apple-darwin \
    --prefix=/usr/local \
    ac_cv_header_stdc=yes
make
sudo make install
