#!/bin/bash
time pypy disgen.py -o /tmp/shit -g &&
time pypy emugen.py -o /tmp/shit -g &&
diff -u /tmp/shit/ARMDecodingTable.cpp ../../../../cached/src/libspec/arm/gen/ARMDecodingTable.cpp &&
diff -u /tmp/shit/ARMInterpreter.cpp ../../../../cached/src/libspec/arm/gen/ARMInterpreter.cpp