# OpenABE environment used by bench/ and e2e/.
# OpenABE is built at the commit used in the paper's testbed; cpabe_split is the
# CLI of the integrated prototype (setup / keygen / encrypt / decrypt), used for
# the L2/L3 latency layers.
FROM ubuntu:24.04

ARG OPENABE_COMMIT=b8f9d3c8a2620c1185ca972248f7af39c1eae68c
ENV ZROOT=/openabe \
    LOCAL_INCLUDE=/usr/local/include \
    LOCAL_LIB_ROOT=/usr/local/lib \
    LD_LIBRARY_PATH=/openabe/deps/root/lib:/openabe/root/lib:/usr/local/lib

COPY build_openabe.sh /tmp/build_openabe.sh
RUN OPENABE_COMMIT=$OPENABE_COMMIT bash /tmp/build_openabe.sh \
    && rm -rf /var/lib/apt/lists/*

# same make rule as the other OpenABE examples
COPY cpabe_split.cpp /openabe/examples/cpabe_split.cpp
RUN printf '\ncpabe_split: cpabe_split.o\n\t$(CXX) -o cpabe_split $(CXXFLAGS) $(LDFLAGS) cpabe_split.cpp $(LIBS)\n' \
        >> /openabe/examples/Makefile \
    && cd /openabe/examples && make ZROOT=/openabe cpabe_split \
    && mkdir -p /openabe/examples/state

WORKDIR /openabe/examples
CMD ["sleep", "infinity"]
