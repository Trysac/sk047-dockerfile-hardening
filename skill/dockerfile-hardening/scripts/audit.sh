#!/bin/sh
set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: audit.sh <Dockerfile>" >&2
    exit 2
fi

file="$1"
if [ ! -f "$file" ]; then
    echo "error: file not found: $file" >&2
    exit 2
fi

if [ ! -s "$file" ]; then
    echo "error: empty Dockerfile: $file" >&2
    exit 2
fi

dir=$(dirname "$file")
has_ignore=0
if [ -f "$dir/.dockerignore" ] && [ -s "$dir/.dockerignore" ]; then
    has_ignore=1
fi

awk -v file="$file" -v has_ignore="$has_ignore" '
BEGIN {
    stage = 0
    findings = 0
    first_copy_line = 0
}
{
    raw = $0
    sub(/^[ \t]+/, "", raw)
    sub(/[ \t]+$/, "", raw)
    if (raw == "" || substr(raw, 1, 1) == "#") {
        next
    }
    n = split(raw, parts, /[ \t]+/)
    kw = tolower(parts[1])

    if (kw == "from") {
        stage++
        stage_line[stage] = NR
        img = parts[2]
        if ( substr(img, 1, 2) == "--" && n >= 3 ) {
            img = parts[3]
        }
        stage_img[stage] = img
        stage_user[stage] = ""
        stage_user_line[stage] = NR
        stage_full_copy[stage] = 0
        stage_dep_fetch[stage] = 0
        stage_manifest[stage] = 0
        stage_r04_reported[stage] = 0

        for (i = 2; i <= n; i++) {
            if (tolower(parts[i]) == "as" && i < n) {
                aliases[tolower(parts[i + 1])] = 1
            }
        }

        low_img = tolower(img)
        if (low_img != "scratch" && !(low_img in aliases)) {
            pinned = 0
            if (index(low_img, "@sha256:") > 0) {
                pinned = 1
            } else {
                slash_n = split(low_img, slash_parts, "/")
                last_seg = slash_parts[slash_n]
                colon_idx = index(last_seg, ":")
                if (colon_idx > 0) {
                    tag = substr(last_seg, colon_idx + 1)
                    if (tag != "" && tag != "latest") {
                        pinned = 1
                    }
                }
            }
            if (pinned == 0) {
                printf "%s:%d: SK047-R02 Base image %s is unpinned or uses :latest\n", file, NR, img
                findings++
            }
        }
    } else if (stage > 0) {
        if (kw == "user") {
            stage_user[stage] = tolower(parts[2])
            stage_user_line[stage] = NR
        } else if (kw == "copy" || kw == "add") {
            from_flag = 0
            first_arg = ""
            for (i = 2; i <= n; i++) {
                if (index(tolower(parts[i]), "--from=") == 1) {
                    from_flag = 1
                } else if (substr(parts[i], 1, 2) != "--" && first_arg == "") {
                    first_arg = parts[i]
                }
            }
            if (from_flag == 0) {
                if (first_copy_line == 0) {
                    first_copy_line = NR
                }
                if (first_arg == "." || first_arg == "./") {
                    if (stage_dep_fetch[stage] == 0 && stage_full_copy[stage] == 0) {
                        stage_full_copy[stage] = NR
                    }
                } else if (index(tolower(raw), "go.mod") > 0 || index(tolower(raw), "cargo.toml") > 0 || index(tolower(raw), "pom.xml") > 0 || index(tolower(raw), "build.gradle") > 0 || index(tolower(raw), ".csproj") > 0) {
                    stage_manifest[stage] = 1
                }
            }
        } else if (kw == "run") {
            low_raw = tolower(raw)
            if (index(low_raw, "go mod download") > 0 || index(low_raw, "cargo fetch") > 0 || index(low_raw, "dependency:go-offline") > 0 || index(low_raw, "dotnet restore") > 0) {
                if (stage_full_copy[stage] > 0 && stage_r04_reported[stage] == 0) {
                    printf "%s:%d: SK047-R04 Full context copied before dependency resolution\n", file, stage_full_copy[stage]
                    findings++
                    stage_r04_reported[stage] = 1
                }
                stage_dep_fetch[stage] = 1
            } else if (index(low_raw, "go build") > 0 || index(low_raw, "cargo build") > 0 || index(low_raw, "mvn package") > 0 || index(low_raw, "dotnet publish") > 0) {
                if (stage_full_copy[stage] > 0 && stage_manifest[stage] == 0 && stage_dep_fetch[stage] == 0 && stage_r04_reported[stage] == 0) {
                    printf "%s:%d: SK047-R04 Full context copied before dependency resolution\n", file, stage_full_copy[stage]
                    findings++
                    stage_r04_reported[stage] = 1
                }
            }
        }
    }
}
END {
    if (stage == 0) {
        print "error: missing FROM instruction" > "/dev/stderr"
        exit 2
    }
    u = stage_user[stage]
    split(u, u_parts, ":")
    u_main = u_parts[1]
    if (u_main == "" || u_main == "root" || u_main == "0") {
        printf "%s:%d: SK047-R01 Final stage is missing a non-root USER instruction\n", file, stage_user_line[stage]
        findings++
    }
    f_img = tolower(stage_img[stage])
    if (index(f_img, "golang") > 0 || index(f_img, "rust") > 0 || index(f_img, "maven") > 0 || index(f_img, "gradle") > 0 || index(f_img, "dotnet/sdk") > 0 || (index(f_img, "jdk") > 0 && index(f_img, "jre") == 0)) {
        printf "%s:%d: SK047-R03 Final stage image %s contains a compiler or SDK\n", file, stage_line[stage], stage_img[stage]
        findings++
    }
    if (has_ignore == 0 && first_copy_line > 0) {
        printf "%s:%d: SK047-R05 Missing .dockerignore alongside Dockerfile\n", file, first_copy_line
        findings++
    }
    if (findings > 0) {
        exit 1
    }
    exit 0
}
' "$file"
