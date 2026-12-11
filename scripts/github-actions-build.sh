#!/bin/bash

set +x # echo commands
set -e # default to exiting on error"

uname -a

EXTRA_PACKAGES=
MACHINE_TYPE=`uname -m`
if [ $MACHINE_TYPE == 'x86_64' ]; then
  EXTRA_PACKAGES=g++-multilib
fi

sudo apt-get update -y
sudo apt-get dist-upgrade -f -y
sudo apt-get install -y $EXTRA_PACKAGES cmake g++ pkg-config zlib1g-dev git python-dev-is-python3 libacl1-dev ninja-build manpages-dev capnproto libcapnp-dev gdb lldb python3-pexpect libzstd1 libzstd-dev jq libc6-dbg rustup
rustup default stable

RR_CMAKE_OPTIONS=""
if [ $REMIX == "true" ]; then
  pushd $HOME
  git clone https://github.com/Pernosco/dynamorio
  cd dynamorio
  git checkout github-undefined-flags
  git submodule update --init --recursive
  mkdir obj
  cd obj
  cmake -DCMAKE_BUILD_TYPE=RELEASE -G Ninja ..
  ninja
  RR_CMAKE_OPTIONS="-DCMAKE_PREFIX_PATH=$HOME/dynamorio/obj -Dremix=TRUE -Ddisable32bit=TRUE"
  popd
fi

mkdir obj
cd obj
cmake -G Ninja -DCMAKE_BUILD_TYPE=DEBUG -Dstaticlibs=FALSE $RR_CMAKE_OPTIONS ..
ninja

cd ../rr-dialogue
cargo build
