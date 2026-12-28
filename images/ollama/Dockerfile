FROM ollama/ollama:latest@sha256:668c3d617fb5909328accbb74eb435e2fde5573a6b8227636c6d90fa0abf52b5

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN set -euo pipefail; \
    rm -f /etc/apt/sources.list; \
    sources=/etc/apt/sources.list.d/ubuntu.sources; \
    sed -i \
      -e 's|^URIs: .*|URIs: https://snapshot.ubuntu.com/ubuntu/20261227T230000Z|' \
      -e '/^Signed-By:/i Snapshot: no' \
      "$sources"; \
    test "$(grep -c '^URIs: https://snapshot.ubuntu.com/ubuntu/20261227T230000Z$' "$sources")" -eq 2; \
    test "$(grep -c '^Snapshot: no$' "$sources")" -eq 2; \
    apt-get -o Acquire::Retries=3 update --error-on=any 2>&1 | tee /tmp/apt-update.log; \
    awk '/^(Get|Hit):/ { if ($2 != "https://snapshot.ubuntu.com/ubuntu/20261227T230000Z") exit 1; count++ } END { if (!count) exit 1 }' /tmp/apt-update.log; \
    packages=( \
      "dpkg=1.22.6ubuntu6.7" \
      "libc-bin=2.39-0ubuntu8.14" \
      "libc6=2.39-0ubuntu8.14" \
      "libexpat1=2.6.1-2ubuntu0.10" \
      "login=1:4.13+dfsg1-4ubuntu3.4" \
      "passwd=1:4.13+dfsg1-4ubuntu3.4" \
      "perl-base=5.38.2-3.2ubuntu0.9" \
    ); \
    for assignment in "${packages[@]}"; do \
      name=${assignment%%=*}; new=${assignment#*=}; \
      old=$(dpkg-query -W -f='${Version}' "$name"); \
      dpkg --compare-versions "$new" gt "$old"; \
    done; \
    apt-get -o Acquire::Retries=3 install --simulate --no-install-recommends "${packages[@]}" > /tmp/apt-simulation.log; \
    if grep -q '^Remv ' /tmp/apt-simulation.log; then exit 1; fi; \
    grep '^Inst ' /tmp/apt-simulation.log | awk '{print $2}' | sort > /tmp/apt-changed; \
    printf '%s\n' "${packages[@]%%=*}" | sort > /tmp/apt-expected; \
    diff -u /tmp/apt-expected /tmp/apt-changed; \
    rm -f /var/cache/apt/archives/*.deb; \
    apt-get -o Acquire::Retries=3 install --download-only --no-install-recommends -y "${packages[@]}"; \
    declare -A expected=( \
      ['dpkg@1.22.6ubuntu6.7']=50bac6c36952bc5cef45d6c1feb6d103569d823560e2668dab3d7594eb684c7b \
      ['libc-bin@2.39-0ubuntu8.14']=0e0338d2f768c6956f36de80d2687a78f383039aed87858460480026529e712b \
      ['libc6@2.39-0ubuntu8.14']=d8a19cfaa7f524f8027ba84763c984c2ca1667cc73f22c8bf9b9f8160e1019b6 \
      ['libexpat1@2.6.1-2ubuntu0.10']=e059cb8b504046e381a472dbe5ae781c940f9cd0f2f958dfd819490b5e6ca942 \
      ['login@1:4.13+dfsg1-4ubuntu3.4']=6b746d6b5a1181d3b966edcaa7c7fa7cdeda5049153ba6f41cfeedae973616b0 \
      ['passwd@1:4.13+dfsg1-4ubuntu3.4']=58a25490f051a4e0d40407d908d619c60c0dfecf23fa6bc1fb8af3c93227a892 \
      ['perl-base@5.38.2-3.2ubuntu0.9']=ce5c683479917ff4b70b0b2f772820a80cbe4ac6860a84091d05a4cf5921eba7 \
    ); \
    shopt -s nullglob; debs=(/var/cache/apt/archives/*.deb); \
    test "${#debs[@]}" -eq 7; declare -A seen=(); \
    for deb in "${debs[@]}"; do \
      name=$(dpkg-deb -f "$deb" Package); version=$(dpkg-deb -f "$deb" Version); key="$name@$version"; \
      test -n "${expected[$key]+present}"; \
      echo "${expected[$key]}  $deb" | sha256sum -c -; seen[$key]=1; \
    done; \
    test "${#seen[@]}" -eq 7; \
    apt-get -o Acquire::Retries=3 install --no-download --no-install-recommends -y "${packages[@]}"; \
    for assignment in "${packages[@]}"; do \
      name=${assignment%%=*}; expected_version=${assignment#*=}; \
      test "$(dpkg-query -W -f='${Version}' "$name")" = "$expected_version"; \
    done; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb /tmp/apt-update.log /tmp/apt-simulation.log /tmp/apt-changed /tmp/apt-expected
