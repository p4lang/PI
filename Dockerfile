# Copyright 2017 Barefoot Networks, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Antonin Bas (antonin@barefootnetworks.com)

FROM p4lang/third-party:latest
LABEL maintainer="P4 Developers <p4-dev@lists.p4.org>"
LABEL description="This Docker image includes only the most widely-used PI \
artifacts: PI core and P4Runtime. It does not include the Thrift-based PI \
implementation for the bmv2 backend."

# Default to using 2 build jobs, which is a good default for CI.
ARG CMAKE_BUILD_PARALLEL_LEVEL=2

# Select the type of image we're building. Use `build` for a normal build, which
# is optimized for image size. Use `test` if this image will be used for
# testing; in this case, the source code and build-only dependencies will not be
# removed from the image.
ARG IMAGE_TYPE=build

ENV PI_DEPS build-essential \
            cmake \
            g++ \
            libboost-dev \
            libboost-system-dev \
            libboost-thread-dev \
            ninja-build \
            pkg-config \
            python3-dev
ENV PI_RUNTIME_DEPS libboost-system1.83.0 \
                    libboost-thread1.83.0 \
                    python3 \
                    python-is-python3

COPY . /PI/
WORKDIR /PI/
RUN apt-get update && \
    apt-get install -y --no-install-recommends $PI_DEPS $PI_RUNTIME_DEPS && \
    PY="${VIRTUAL_ENV:+${VIRTUAL_ENV}/bin/python}" && \
    PYTHON_SITE=$(${PY:-python3} -c "import sysconfig; print(sysconfig.get_path('purelib'))") && \
    cmake -S . -B build -G Ninja \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_INSTALL_PREFIX=/usr/local \
      -DPI_ENABLE_WERROR=ON \
      -DPI_WITH_BMV2=OFF \
      -DPI_WITH_PROTO=ON \
      -DPI_WITH_SYSREPO=ON \
      -DPI_PYTHON_INSTALL_DIR="$PYTHON_SITE" && \
    cmake --build build && \
    cmake --install build --strip && \
    ldconfig && \
    uv pip install ptf scapy grpcio googleapis-common-protos protobuf==3.20 p4runtime && \
    ((test "$IMAGE_TYPE" = "build" && \
      apt-get purge -y $PI_DEPS && \
      apt-get autoremove --purge -y && \
      rm -rf /PI /var/cache/apt/* /var/lib/apt/lists/* && \
      echo 'Build image ready') || \
    (test "$IMAGE_TYPE" = "test" && \
      echo 'Test image ready'))
