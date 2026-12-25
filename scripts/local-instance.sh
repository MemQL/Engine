#!/usr/bin/env bash
# Bring up or remove one explicitly owned single-node development cluster, or
# replace its master key.
set -euo pipefail
# What the calling shell exports reaches this one, its options too. A trace would
# show the secrets. A name that is used here would hand what is in it on to every
# program, and allexport each name. And a key of that shell has no place here.
{ set +aCkvx; } 2>/dev/null
unset MEMQL_MASTER_KEY MEMQL_MASTER_KEY_SECOND first second had new line password token
umask 077
# A cd looks there first, and this script builds the source it stands in.
unset CDPATH
fail() { printf '%s\n' "$*" >&2; exit 1; }

action=${1:-}
case "$action" in up|down|key-new|key-swap|key-drop|key-fetch) ;; *) fail "expected up, down, key-new, key-swap, key-drop or key-fetch" ;; esac
name=${LOCAL_INSTANCE:-memql-local}
namespace=${LOCAL_NAMESPACE:-}
label='io.memql.local.install'
[[ $name =~ ^[a-z][a-z0-9-]{0,28}[a-z0-9]$ ]] || fail "invalid instance name"
a_namespace='^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$'
[[ -z $namespace || $namespace =~ $a_namespace ]] || fail "invalid namespace"
state=${LOCAL_STATE:-${XDG_STATE_HOME:-$HOME/.local/state}/memql/$name}
[[ $state = /* && $state != / ]] || fail "use an absolute private state directory"
if [[ $action != up && ! -s $state/owner ]]; then fail "cannot verify cluster ownership"; fi
mkdir -p "$state"
[[ ! -L $state && -O $state ]] || fail "use a private state directory owned by this user"
# The directory itself is locked. The lock goes with the last program that works
# here: a command that is killed keeps nobody out, and what it has started does.
exec 9< "$state"
locked=0
perl -MFcntl=:flock -e 'open my $dir, "<&=", 9 or die $!; flock $dir, LOCK_EX | LOCK_NB or exit($!{EWOULDBLOCK} ? 75 : die $!)' || locked=$?
[[ $locked != 75 ]] || fail "another operation holds the state directory lock"
[[ $locked == 0 ]] || fail "cannot lock the state directory: that takes Perl, and a file system that knows locks"
# On the file system of the state, where a finished file takes the place of the
# one in use in one step. What a killed command has left goes, a key in it too.
tmp=$state/.memql-local.tmp
rm -rf "$tmp"
mkdir "$tmp"
changing= by_hand=
cleanup() {
    rm -rf "$tmp"
    [[ -z $changing ]] || printf '%s\n' "This has ended before it was done. No key is lost: node.env and retired-master-keys hold each one that is in use. Run 'make local-$action' again, and it goes on from here." >&2
    [[ -z $by_hand ]] || printf '%s\n' "$by_hand" >&2
}
trap cleanup EXIT

# A recorded random owner is also attached to the server container. A cluster
# with a matching display name is never enough to authorize use or deletion.
# Docker answers with a table, and that has its headings without such a container too.
# So a question that fails, or that nobody answers, does not mean that there is none.
server="k3d-$name-server-0"
owner=$(cat "$state/owner" 2>/dev/null || true)
{ found=$(docker ps --all --filter "name=^$server\$" --format "table {{.Names}} {{.Label \"$label\"}}") && [[ -n $found ]]; } || fail "Docker does not say whether there is a cluster $name"
exists=false
if [[ $found == *$'\n'* ]]; then
    [[ -n $owner && ${found#*$'\n'} == "$server $owner" ]] || fail "cannot verify cluster ownership"
    exists=true
fi
if [[ -f $state/name ]]; then
    [[ $(cat "$state/name") == "$name" ]] || fail "state directory belongs to a different instance"
fi
# Whose the database is: "dedicated" is the cluster's own, which goes with it. No key
# command asks.
whose=
if [[ $action != key-* ]]; then whose=$(cat "$state/profile" 2>/dev/null || true); fi
# The first up writes down which namespace the instance is in, and every command goes
# by that. Where it is not known, cluster_has finds it. Nobody has to know it when the
# whole cluster goes, and its database with it.
says=LOCAL_NAMESPACE recorded= instead="Take LOCAL_NAMESPACE out of the shell"
if [[ -e $state/namespace && $action,$whose != down,dedicated ]]; then recorded=$(cat "$state/namespace"); fi
if [[ $recorded =~ $a_namespace ]]; then
    [[ -z $namespace || $namespace == "$recorded" ]] || fail "The instance is in the namespace $recorded, as $state/namespace says, and $says says $namespace. $instead, or delete that file when the other one is meant."
    says=$state/namespace namespace=$recorded instead="Delete that file"
fi
export KUBECONFIG="$state/kubeconfig"

connect() {
    k3d kubeconfig get "$name" > "$tmp/config"
    # Docker assigns the exposed port atomically. k3d can leave the requested
    # port (zero) in the generated connection info; use the actual loopback bind.
    binding=$(docker port "$server" 6443/tcp)
    [[ $binding =~ ^127\.0\.0\.1:[1-9][0-9]*$ ]] || fail "unexpected cluster API binding"
    kubectl --kubeconfig "$tmp/config" config set-cluster "k3d-$name" --server="https://$binding" >/dev/null
    mv "$tmp/config" "$KUBECONFIG"
}
k() { kubectl --kubeconfig "$KUBECONFIG" --context "k3d-$name" --namespace "$namespace" "$@"; }

# The master key. component/masterkey/MASTER_KEY.md says how it is replaced, and
# what a person does between the commands. node.env is what the nodes are to hold,
# and they follow it. A key that was taken away is in retired-master-keys, one a
# line: when, its mark, and the key. A key is written into its next file before it
# goes from the one it is in, and no command writes over a key of the cluster that
# is in neither. So no key is lost, wherever a command ends.
#
# A file with secrets is written as "( ... ) > file". When a disk is full, what an
# older bash could not write otherwise comes out where the script prints. It also
# goes on when it cannot open a file for "< file" behind a loop.

# marks names each key that it reads, the last word of a line, as the nodes do: by
# twelve characters that give nothing away.
marks() { perl -MDigest::SHA=hmac_sha256_hex -ne 'print substr(hmac_sha256_hex("memql master key mark", pack "H*", $1), 0, 12), "\n" if /(?:^|\s)([0-9A-Fa-f]{64})\s*$/'; }
mark() { printf '%s\n' "$1" | marks; }

# read_keys takes the two keys from a file of settings, and their marks, and answers in
# has_settings whether it has any other. It shows no line, because each can be a key.
# kubectl would show one that is no setting. A line for a key that holds something else
# does not count as one without: it would be written over, and it can be a key with a
# character behind it that nobody sees.
both_keys='^MEMQL_MASTER_KEY(_SECOND)?$'
read_keys() {
    local from=${1##*/} number=0 seen=' ' remark='^[[:space:]]*(#.*)?$' setting='^[[:space:]]*([A-Za-z_.-][A-Za-z0-9_.-]*)=(.*)$'
    local which key=$'^[ \t\r]*([0-9A-Fa-f]{64})?[ \t\r]*$'
    first= second= has_settings=
    [[ -r $1 ]] || fail "$from cannot be read"
    while IFS= read -r line || [[ -n $line ]]; do
        number=$((number + 1))
        if [[ $line =~ $remark ]]; then continue; fi
        [[ $line =~ $setting ]] || fail "$from: line $number is no setting"
        which=${BASH_REMATCH[1]} line=${BASH_REMATCH[2]}
        if [[ ! $which =~ $both_keys ]]; then has_settings=true; continue; fi
        [[ $seen != *" $which "* ]] || fail "$from: $which comes twice"
        seen+="$which "
        [[ $line =~ $key ]] || fail "$from: $which holds something that is no key, and a key is 64 hexadecimal characters. It can be one with something beside it. Put it right by hand, and run this again."
        if [[ $which == MEMQL_MASTER_KEY ]]; then first=${BASH_REMATCH[1]}; else second=${BASH_REMATCH[1]}; fi
    done < "$1"
    first_mark=$(mark "$first")
    second_mark=$(mark "$second")
}

# has_first makes sure that read_keys has found a first key in node.env.
has_first() { [[ -n $first ]] || fail "node.env: MEMQL_MASTER_KEY holds no key"; }

# taken_away is the mark of each key in retired-master-keys.
taken_away() {
    [[ -e $state/retired-master-keys ]] || return 0
    [[ -f $state/retired-master-keys && -r $state/retired-master-keys ]] || fail "retired-master-keys cannot be read"
    marks < "$state/retired-master-keys"
}

# in_no_file answers which of these marks name a key that is neither in node.env, by
# what read_keys has taken from it, nor in retired-master-keys. Without a key in
# node.env it is all of them: the nodes would have none to start with.
in_no_file() {
    local kept="$first_mark $second_mark" of all=
    for of in "$@"; do
        if [[ $kept != *"$of"* && -n $first_mark ]]; then kept+=" $(taken_away)" || exit 1; fi
        if [[ $kept != *"$of"* ]]; then all+="${all:+ and }the key $of" kept+=" $of"; fi
    done
    printf '%s' "$all"
}

# cluster_has takes the two keys that the cluster has now, as read_keys does. Those
# of its settings that are called so are in instance-secrets then. There are none
# before the first node.env is applied. Of one that is not there kubectl says nothing,
# and ends well, also when only the namespace is a wrong one. So it is asked for the
# list of all namespaces: an empty list is an answer, and nothing is none.
cluster_has() {
    local where
    k get secret --all-namespaces --field-selector metadata.name=instance-secrets -o json > "$tmp/secrets"
    { [[ -s $tmp/secrets ]] && where=$(jq -er '[.items[].metadata.namespace] | join(" and ")' "$tmp/secrets"); } || fail "The cluster does not say which keys it has."
    by_hand= # it has answered
    [[ $where != *' and '* ]] || fail "The cluster has instance-secrets in the namespaces $where, and these commands know one instance. Look which one is in use, and delete the other by hand. A key that only that one has goes with it."
    [[ -z $where || -z $namespace || $where == "$namespace" ]] || fail "The instance is in the namespace $where, and $says says $namespace. $instead, and run this again."
    namespace=${namespace:-${where:-memql}}
    jq -r --arg called "$1" '.items[].data // {} | to_entries[] | select(.key | test($called)) | "\(.key)=\(.value | @base64d)"' "$tmp/secrets" > "$tmp/instance-secrets"
    read_keys "$tmp/instance-secrets"
}

# compare takes the keys of node.env, and says in alone which keys only the cluster
# has.
compare() {
    local starts
    cluster_has "$both_keys"
    alone="$first_mark $second_mark" starts=$first_mark
    first= second= first_mark= second_mark=
    if [[ -s $state/node.env ]]; then read_keys "$state/node.env"; fi
    alone=$(in_no_file $alone)
    [[ -n $alone ]] || return 0
    changing= # it would say that no key is lost
    [[ -n $starts ]] || fail "The cluster has $alone as its second one, and no first one: no command makes that. Write it into node.env by hand, as MEMQL_MASTER_KEY_SECOND, or as MEMQL_MASTER_KEY when there is no key. Then run 'make local-up'."
}

# cluster_is_known ends a command that would write over a key in the cluster which is
# nowhere else, or remove it with the cluster. A state directory can be a copy, or
# from an earlier day.
cluster_is_known() {
    compare
    [[ -z $alone ]] || fail "The cluster has $alone, and node.env in $state has not: it is from another day, or gone. So the cluster stays as it is. 'make local-key-fetch' brings its keys into node.env, and shows none of them. Then run this again."
}

# apply_node_env gives the cluster what node.env says, and looks itself whether that
# writes over a key. A node reads it when it starts. Keep secret values out of argv,
# terminal output and resource annotations.
#
# A setting that somebody has changed with kubectl edit is theirs too from then on: an
# apply cannot change it, and one that is only left out stays. So the keys are written
# first, into the secret that was looked at. When it is another one by then, the cluster
# refuses. Nobody has looked at the other settings. Where one of them is somebody
# else's, and differs, kubectl says so and stops.
apply_node_env() {
    cluster_is_known
    k create secret generic instance-secrets --from-env-file="$state/node.env" --dry-run=client -o json > "$tmp/given"
    if [[ -s $tmp/instance-secrets ]]; then
        jq --arg keys "$both_keys" --slurpfile given "$tmp/given" '
            def those(is_key): with_entries(select((.key | test($keys)) == is_key));
            .items[0] | .data |= those(false) + ($given[0].data | those(true))' "$tmp/secrets" | k replace -f - ||
            { changing=; fail "The cluster has not taken the keys of node.env. No key is lost. Run 'make local-$action' again: it looks first which ones the cluster has by then."; }
    fi
    k apply --server-side --field-manager=memql-local -f "$tmp/given"
}

# random makes a secret of so many bytes. It goes into a variable before it is written:
# where it is an argument nobody notices that there is none.
random() {
    local made
    { made=$(openssl rand "$1" "$2") && [[ -n $made ]]; } || fail "openssl makes no secret"
    printf '%s' "$made"
}

# put has a finished file take the place of the one in use. Its text goes to the
# disk before its name does: also when the power fails, one of the two is there,
# and whole. On a Mac a sync ends at the drive's own cache, and only F_FULLFSYNC,
# which is 51, goes further.
put() {
    perl -MIO::Handle -e 'open my $file, "+<", $ARGV[0] or die $!; $^O eq "darwin" && fcntl($file, 51, 0) or $file->sync or die $!' "$tmp/$1"
    mv -f "$tmp/$1" "$state/$1"
}

# write_keys puts these two keys, or this one, into node.env. Every other line is as
# it is there, or in another file.
write_keys() {
    local written= either='^[[:space:]]*MEMQL_MASTER_KEY(_SECOND)?='
    key_lines() { printf 'MEMQL_MASTER_KEY=%s\n' "$1"; [[ -z $2 ]] || printf 'MEMQL_MASTER_KEY_SECOND=%s\n' "$2"; }
    cat "${3:-$state/node.env}" | (
        while IFS= read -r line || [[ -n $line ]]; do
            if [[ ! $line =~ $either ]]; then
                printf '%s\n' "$line"
            elif [[ -z $written ]]; then
                written=true
                key_lines "$1" "$2"
            fi
        done
        [[ -n $written ]] || key_lines "$1" "$2"
    ) > "$tmp/node.env"
    read_keys "$tmp/node.env"
    has_first
    put node.env
}

# retire keeps a key among those that were taken away.
retire() {
    local now of
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    of=$(mark "$1")
    (
        if [[ -f $state/retired-master-keys ]]; then perl -lne "print unless / $of /" < "$state/retired-master-keys"; fi
        printf '%s %s %s\n' "$now" "$of" "$1"
    ) > "$tmp/retired-master-keys"
    put retired-master-keys
}

if [[ $action == down ]]; then
    [[ -s $state/name && -n $owner ]] || fail "cannot verify cluster ownership"
    # The keys go only with a database that is the cluster's own, and this file says so.
    keeps=true
    case "$whose" in
    dedicated) keeps= ;;
    shared) ;;
    *) printf '%s\n' "profile in $state does not say whose the database is. So it counts as a shared one, and its keys stay." ;;
    esac
    if [[ $exists == true && -n $keeps ]]; then
        printf 'The shared database stays, and needs its keys. So the cluster has to be running: it is asked first which ones it has.\n'
        if [[ -s $state/node.env ]]; then read_keys "$state/node.env"; fi
        kept=$(taken_away)
        kept=${kept//$'\n'/ and }
        by_hand="The cluster stays: each key that only it has would go with it. If it does not run, start it and run this again:
  k3d cluster start $name
If it does not start any more, delete it by hand, and then run 'make local-down' again. What is sealed with a key that only the cluster has is lost then.
  k3d cluster delete $name
Here node.env has ${first_mark:-no key}${second_mark:+ and $second_mark}, and retired-master-keys has ${kept:-none}."
        connect
        cluster_is_known
    fi
    if [[ $exists == true ]]; then k3d cluster delete "$name"; fi
    if [[ -n $keeps ]]; then
        rm -f "$state/kubeconfig"
        printf 'Shared database and instance keys retained in %s.\n' "$state"
        exit 0
    fi
    # The owner goes last: without it this cannot be run again.
    rm -f "$state/node.env" "$state/retired-master-keys" "$state/master-key-change" "$state/identity.env" "$state/name" "$state/namespace" "$state/kubeconfig" "$state/config.env" "$state/profile" "$state/image-pins.json" "$state/owner"
    exit 0
fi

if [[ $action == key-* ]]; then
    [[ $exists == true ]] || fail "The instance is not running. Start it with 'make local-up' first."
    taken_away >/dev/null
    connect
fi

# The keys of the cluster come home, and what node.env had for them is kept. It gets the
# other settings of the cluster only when it has none, and then its remarks stay.
if [[ $action == key-fetch ]]; then
    compare
    if [[ -z $alone ]]; then
        printf 'Each key that the cluster has is in a file here.\n'
        exit 0
    fi
    had="$first $second" from=$state/node.env moved=
    if [[ -n $has_settings ]]; then
        cluster_has "$both_keys"
    else
        odd=$(jq -r '[.items[].data // {} | to_entries[] | select("\(.key)=\(.value | @base64d)" | test("^[A-Za-z_.-][A-Za-z0-9_.-]*=[^\n]*\n*\\z") | not) | .key] | join(" and ")' "$tmp/secrets")
        [[ -z $odd ]] || fail "node.env has no settings, and those of the cluster do not fit into it, one line for each: $odd. Write what the nodes need into node.env by hand, without the keys. Then run this again, and it brings those."
        cluster_has ''
        from=$tmp/settings
        ( if [[ -s $state/node.env ]]; then cat "$state/node.env"; printf '\n'; fi; cat "$tmp/instance-secrets" ) > "$from"
    fi
    for line in $had; do
        of=$(mark "$line")
        if [[ $of != "$first_mark" && $of != "$second_mark" ]]; then
            retire "$line"
            moved+="${moved:+ and }$of"
        fi
    done
    # That was about the other keys.
    rm -f "$state/master-key-change"
    write_keys "$first" "$second" "$from"
    printf 'node.env has the keys of the cluster now, %s.\n' "$first_mark${second_mark:+ first and $second_mark second}"
    [[ -z $moved ]] || printf '%s\n' "What it had before is in retired-master-keys: $moved. If something does not open now, it can be sealed with that. Give it to the nodes as their second key, and 'master-key check' shows whether it opens what is stored: component/masterkey/MASTER_KEY.md."
    exit 0
fi

if [[ $action == key-* ]]; then
    one_key_only="The nodes here run a release that knows one key only. Bring up a newer one with 'make local-up' first, published images with their LOCAL_IMAGE_PINS."

    # remember writes down, in marks and never in keys, when which key was made
    # last, and what this command is about to do to which key. After a stop the same
    # command goes on by that.
    remember() {
        changing=$1
        printf '%s %s %s %s\n' "$made_at" "$newest" "$1" "$2" > "$tmp/master-key-change"
        put master-key-change
    }

    # master_key asks the program that runs as a node, once more and beside it. One of an
    # older release starts as one more node instead, whatever it is asked. That logs, and it
    # never ends: so the first line of its log ends the question.
    master_key() { k exec "deployment/$1" -c node -- /proc/1/exe master-key "$2" | perl -ne 'exit 75 if /^\{"/; print'; }
    knows_two_keys() {
        [[ $2 != 75 ]] || fail "$one_key_only The node of deployment/$1 was asked for its keys, and runs a second time in its pod since. That ends with the update, or when it is restarted."
    }

    # ask learns which keys the nodes say they hold. The one that is asked can be
    # starting or ending just now, so it is asked again for a minute. Only an answer is
    # one: kubectl ends well too when the connection is gone before there is a word.
    ask() {
        local n ended
        for ((n = 0; n < 12; n++)); do
            ended=0
            master_key api status > "$tmp/status" 2> "$tmp/why" || ended=$?
            knows_two_keys api $ended
            if [[ $ended == 0 && -s $tmp/status ]] && jq -e .state "$tmp/status" >/dev/null 2>&1; then
                nodes_are_known
                return 0
            fi
            sleep 5
        done
        cat "$tmp/why" >&2
        fail "The API node does not say which keys the nodes hold."
    }

    # nodes_are_known ends a command when a node holds a key that is nowhere else. It
    # starts again with those of node.env alone.
    nodes_are_known() {
        local held only
        held=$(jq -r '.nodes[] | .seals, .opens' "$tmp/status")
        only=$(in_no_file $held)
        [[ -n $only ]] || return 0
        cluster_is_known
        changing=
        fail "A node holds $only, and neither the cluster nor a file in $state has it. Put it back into node.env by hand before the nodes start again: they would lose it."
    }

    # others names each node in service that says it holds other keys than these two,
    # or this one. With the word "all" it names everything that a command waits for:
    # a node that says nothing as well, when it has to hold two.
    others() {
        jq -r --arg first "$1" --arg second "$2" --arg all "${3:-}" '
            [.nodes[] | select(.says and .seals + .opens == "" | not)] as $nodes
            | [($nodes[] | select(.says and (.seals != $first or .opens != $second))
                   | "  \(.id) holds \(.seals)" + if .opens == "" then " alone" else " first and \(.opens) second" end),
               ($nodes[] | select($all != "" and $second != "" and (.says | not))
                   | "  \(.id) has not said for a while which keys it holds. A node that ended without a word counts for up to 30 minutes."),
               if any($nodes[]; .says and .seals == $first and .opens == $second) then empty
               else "  no node says yet that it holds them" end] as $others
            | if $others == [] and $all != "" and (.state == "not_ready" or $second == "" and .state != "one_key")
              then "  the node that was asked says \(.state)" else $others[] end' "$tmp/status"
    }

    # follow gives the nodes the keys of node.env, and waits until each one in
    # service says that it holds them.
    follow() {
        local said= n
        ask
        apply_node_env >/dev/null
        who=$(others "$first_mark" "$second_mark")
        if [[ -n $who ]]; then k rollout restart deployment/identity deployment/api >/dev/null; fi
        k rollout status deployment/identity --timeout=4m >/dev/null
        k rollout status deployment/api --timeout=4m >/dev/null
        for ((n = 0; n < 62; n++)); do
            ask
            who=$(others "$first_mark" "$second_mark" all)
            [[ -n $who ]] || return 0
            [[ $who == "$said" ]] || printf 'Waiting, because\n%s\n' "$who"
            said=$who
            if ((n < 24)); then sleep 5; else sleep 60; fi
        done
        fail "It has waited for 40 minutes."
    }

    # settle has the nodes follow, and writes down that nothing is open any more.
    settle() {
        changing=$action
        follow
        remember - -
        changing=
    }

    # refuse ends a command that has changed nothing.
    refuse() {
        printf '%s\n' "$*" >&2
        [[ $doing == - || $doing == "$action" ]] || printf '%s\n' "'make local-$doing' was stopped before it was done. Run it again first." >&2
        exit 1
    }

    # opens_nothing is whether the second key opens nothing any more, by a node that
    # holds it. It takes the words and the exit status together.
    opens_nothing() {
        local ended=0
        master_key "$1" check > "$tmp/look" 2>&1 || ended=$?
        knows_two_keys "$1" $ended
        [[ $ended == 0 && $'\n'$(cat "$tmp/look")$'\n' == *$'\nThe second key opens nothing here.\n'* ]]
    }
    opens_something() { [[ $(cat "$tmp/look") == *'still opens something'* ]]; }
    has_no_second() { [[ $(cat "$tmp/look") == *'MEMQL_MASTER_KEY_SECOND is not set'* ]]; }

    # stays says why the second key does not go.
    stays() {
        cat "$tmp/look" >&2
        if opens_something; then refuse "$goes stays. An owner has to start again: what is left is sealed with $first_mark then."; fi
        refuse "$goes stays: there is no answer to whether it opens something. Run this again."
    }

    # look_again is for a command that goes on after a stop. Rows of a backup can have
    # come back since, and what the nodes say of themselves is among them. So a node of
    # each kind is asked whatever is said there, and what it finds gives every node the
    # key back. A node that ended without a word counts for three minutes. When none
    # holds the key any more, nobody can look, and that is said.
    look_again() {
        local n of without
        for ((n = 0; n < 40; n++)); do
            ask
            who=$(jq -r --arg goes "$goes" '.nodes[] | select(.says and .opens == $goes) | "  \(.id)"' "$tmp/status")
            without=
            for of in api identity; do
                if opens_nothing "$of"; then return 0; fi
                if opens_something; then give_back; fi
                if has_no_second; then without+=" $of"; fi
            done
            if [[ -z $who && $without == ' api identity' ]]; then
                printf 'No node that was asked holds %s any more, so nobody could look whether it opens something. It is in %s.\n' "$goes" "$state/retired-master-keys"
                return 0
            fi
            if ((n == 0)); then
                printf 'Waiting for an answer to whether %s opens something.\n' "$goes"
                [[ -z $who ]] || printf 'It is held by\n%s\n' "$who"
            fi
            sleep 5
        done
        stays
    }

    give_back() {
        second=$(perl -lne "print \$1 if / $goes (\\S+)/" < "$state/retired-master-keys")
        second_mark=$(mark "$second")
        [[ $second_mark == "$goes" ]] || fail "$goes still opens something, and its line in retired-master-keys is damaged. Put the key back into node.env by hand, as MEMQL_MASTER_KEY_SECOND."
        printf '%s still opens something. Every node gets it back as its second key.\n' "$goes"
        changing=$action
        write_keys "$first" "$second"
        settle
        stays
    }

    cluster_is_known
    has_first
    takes=$(k get deployment identity api -o jsonpath='{.items[*].spec.template.spec.containers[*].env[?(@.name=="MEMQL_MASTER_KEY_SECOND")].name}')
    [[ $takes == 'MEMQL_MASTER_KEY_SECOND MEMQL_MASTER_KEY_SECOND' ]] || fail "$one_key_only"
    made_at=- newest=- doing=- about=-
    if [[ -f $state/master-key-change ]]; then
        record=$(cat "$state/master-key-change")
        if [[ $record =~ ^(-|[0-9TZ:-]+)\ (-|[0-9a-f]{12})\ (-|key-new|key-swap|key-drop)\ (-|[0-9a-f]{12})$ ]]; then
            made_at=${BASH_REMATCH[1]} newest=${BASH_REMATCH[2]} doing=${BASH_REMATCH[3]} about=${BASH_REMATCH[4]}
        else
            printf '%s\n' "master-key-change in $state is damaged. So it is not known here which key was made last, or what was stopped. No key was in it." >&2
        fi
    fi

    # A command that was stopped after it had changed node.env goes on. Any other
    # first makes sure of everything it stands on, and refuses otherwise.
    going_on=
    case "$action" in
    key-new)
        if [[ $doing == key-new && ( $about == "$first_mark" || $about == "$second_mark" ) ]]; then
            going_on=true
        else
            [[ -z $second ]] || refuse "There is a second key already, $second_mark beside $first_mark. 'make local-key-swap' lets the two change places, and 'make local-key-drop' takes the second one away."
            ask
            who=$(others "$first_mark" '')
            [[ -z $who ]] || refuse "Every node has to hold the key of node.env, $first_mark, and no other. But"$'\n'"$who"
            if [[ $(jq -r .state "$tmp/status") != one_key ]]; then
                jq -r '"\(.state): \(.next)"' "$tmp/status" >&2
                refuse "The last replacement has not come to its end, and it needs $(jq -r --arg first "$first_mark" '[.from, .to] - [$first] | join(" and ")' "$tmp/status") too. Give that key back to the nodes first, as MEMQL_MASTER_KEY_SECOND in node.env. component/masterkey/MASTER_KEY.md says how."
            fi
            new=$(random -hex 32)
            newest=$(mark "$new")
            made_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
            remember key-new "$newest"
            write_keys "$first" "$new"
            printf 'The new key is %s. The one in use is %s.\n' "$newest" "$first_mark"
        fi
        ;;
    key-swap)
        if [[ $doing == key-swap && $about == "$first_mark" ]]; then
            going_on=true
        else
            [[ -n $second ]] || refuse "There is no second key. The one key is $first_mark."
            ask
            who=$(others "$first_mark" "$second_mark" all)
            [[ -z $who ]] || refuse "Every node in service has to hold both keys as node.env has them, $first_mark first and $second_mark second. But"$'\n'"$who"
            remember key-swap "$second_mark"
            write_keys "$second" "$first"
        fi
        ;;
    key-drop)
        KEY=${KEY:-}
        [[ -z $KEY || $KEY =~ ^[0-9a-f]{12}$ ]] || refuse "KEY is not the mark of a key: that is 12 characters, 0 to 9 and a to f."
        goes=$second_mark
        if [[ $doing == key-drop && -z $second && $about != "$first_mark" ]]; then
            going_on=true
            goes=$about
        fi
        [[ -n $goes ]] || refuse "There is no second key. The one key is $first_mark."
        [[ -z $KEY || $KEY == "$goes" ]] || refuse "$KEY is not the second key. That is $goes, and $first_mark comes first."
        if [[ -n $going_on ]]; then
            look_again
        else
            # It was stopped while it gave the key back, or before it took it away.
            if [[ $doing == key-drop && $about == "$goes" ]]; then settle; fi
            ask
            stands=$(jq -r '"\(.state) \(.from) \(.to)"' "$tmp/status")
            if [[ $stands != "done $second_mark $first_mark" ]]; then
                jq -r '"\(.state): \(.next)", (.heldBy // [] | .[] | "  held by \(.)")' "$tmp/status" >&2
                refuse "$second_mark stays. It goes only when the nodes hold both keys as node.env has them, $first_mark first, and say that they are done."
            fi
            sealed=$(jq -r .sealedAgain "$tmp/status")
            if [[ $sealed == 0 && -z $KEY ]]; then
                printf '%s\n' "$second_mark has sealed nothing here. So it can be the new key, and $first_mark, which comes first, the one that was to go." >&2
                if [[ $newest == "$first_mark" || $newest == "$second_mark" ]]; then printf '%s\n' "$newest was made last, at $made_at." >&2; fi
                refuse "If $second_mark is the new one: make local-key-swap, and start again."$'\n'"If you are sure that it is the old one: make local-key-drop KEY=$second_mark"
            fi
            opens_nothing api || stays
            remember key-drop "$second_mark"
            retire "$second"
            write_keys "$first" ''
            printf '%s opens nothing here any more. It is in %s now.\n' "$goes" "$state/retired-master-keys"
        fi
        ;;
    esac
    changing=$action
    if [[ -n $going_on ]]; then printf 'Going on where this was stopped.\n'; fi
    if [[ $action == key-new && $second_mark == "$newest" ]]; then
        printf 'Every node gets the new key as its second one.\n'
        follow
        write_keys "$second" "$first"
    fi
    if [[ -n $second ]]; then
        printf 'Every node gets %s first and %s second.\n' "$first_mark" "$second_mark"
    else
        printf 'Every node gets %s alone.\n' "$first_mark"
    fi
    follow
    jq -r '"\(.state): \(.next)"' "$tmp/status"
    remember - -
    changing=
    exit 0
fi

root=$(cd "$(dirname "$0")/.." && pwd)
profile=${LOCAL_DATABASE_MODE:-dedicated}
case "$profile" in dedicated|shared) ;; *) fail "LOCAL_DATABASE_MODE must be dedicated or shared" ;; esac
domain=${LOCAL_DOMAIN:-memql.localhost}
origin=${LOCAL_IDENTITY_ORIGIN:-https://identity.$domain}
[[ $domain =~ ^[a-z0-9.-]+$ && $origin =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || fail "invalid instance domain or identity origin"
case "$whose" in
"$profile") ;;
dedicated|shared) fail "database mode differs from the existing instance" ;;
*) [[ ! -s $state/node.env || -n ${LOCAL_DATABASE_MODE:-} ]] || fail "profile in $state does not say whose the database is. Say it with LOCAL_DATABASE_MODE: dedicated for one in the cluster, whose keys go with it, or shared." ;;
esac
if [[ $exists == true ]]; then
    connect
    cluster_is_known
fi
namespace=${namespace:-memql}
if [[ ! -f $state/node.env && $profile == shared ]]; then
    [[ -n ${LOCAL_DATABASE_DSN:-} && $LOCAL_DATABASE_DSN != *$'\n'* && $LOCAL_DATABASE_DSN != *$'\r'* ]] || fail "supply this instance's provisioned database in LOCAL_DATABASE_DSN"
fi
pins=${LOCAL_IMAGE_PINS:-}
if [[ -z $pins && -f $state/image-pins.json ]]; then pins=$state/image-pins.json; fi
if [[ -n $pins ]]; then
    # Validate one immutable reference per role before changing instance state.
    # Keep the snapshot used for this run even if the caller edits its file.
    jq -ecs '
        if length == 1 then .[0] else null end |
        select(type == "object" and keys == ["api","database","identity"]) |
        select(all(.[]; type == "string" and test(
            "^((localhost|[a-z0-9-]+(\\.[a-z0-9-]+)+)(:[0-9]+)?|[a-z0-9-]+:[0-9]+)/([a-z0-9]+([._-][a-z0-9]+)*/)*[a-z0-9]+([._-][a-z0-9]+)*@sha256:[0-9a-f]{64}\\z"
        )))' "$pins" > "$tmp/pins.json" || fail "invalid image pins"
fi
registry_args=()
if [[ -n ${LOCAL_REGISTRY_CONFIG:-} ]]; then
    [[ -f $LOCAL_REGISTRY_CONFIG && -r $LOCAL_REGISTRY_CONFIG ]] || fail "cannot read local registry configuration"
    registry_args+=(--registry-config "$LOCAL_REGISTRY_CONFIG")
fi
if [[ -n ${LOCAL_REGISTRY_NETWORK:-} ]]; then
    registry_args+=(--network "$LOCAL_REGISTRY_NETWORK")
fi
if [[ -z $pins ]]; then
    # The node is built from this source. Published images were checked before.
    # Through a path: a function of the calling shell can have the name bash.
    /usr/bin/env bash -p "$root/scripts/check-rules.sh"
fi
if [[ -z $owner ]]; then
    owner=$(random -hex 16)
    printf '%s\n' "$owner" > "$state/owner"
fi
printf '%s\n' "$name" > "$state/name"
printf '%s\n' "$namespace" > "$state/namespace"
printf '%s\n' "$profile" > "$state/profile"
if [[ ! -f $state/node.env ]]; then
    if [[ $profile == dedicated ]]; then
        password=$(random -hex 32)
        ( printf 'POSTGRES_PASSWORD=%s\nMEMQL_DATABASE_DSN=postgres://memql:%s@postgres:5432/memql?sslmode=disable\n' "$password" "$password" ) > "$tmp/node.env"
    else
        ( printf 'MEMQL_DATABASE_DSN=%s\n' "$LOCAL_DATABASE_DSN" ) > "$tmp/node.env"
    fi
    new=$(random -hex 32)
    token=$(random -hex 32)
    ( printf 'MEMQL_MASTER_KEY=%s\nMEMQL_NODE_BOOTSTRAP_TOKEN=%s\n' "$new" "$token" ) >> "$tmp/node.env"
    mv "$tmp/node.env" "$state/node.env"
fi
if [[ ! -f $state/identity.env ]]; then
    new=$(random -base64 32)
    ( printf 'MEMQL_IDENTITY_SIGNING_KEY_B64=%s\n' "$new" ) > "$tmp/identity.env"
    mv "$tmp/identity.env" "$state/identity.env"
fi
cat > "$state/config.env" <<CONFIG
MEMQL_SERVICE_NAME=memql
MEMQL_DOMAIN=$domain
MEMQL_DEPLOY_PROVIDER=docker-local
MEMQL_IDENTITY_ENABLED=true
MEMQL_IDENTITY_BASE_URL=$origin
MEMQL_IDENTITY_VERIFIER_BASE_URL=http://identity:8080
MEMQL_IDENTITY_VERIFIER_EXPECTED_ISSUER=$origin
MEMQL_IDENTITY_VERIFIER_AUDIENCE=memql
MEMQL_IDENTITY_ALLOW_INSECURE_BOOTSTRAP=1
MEMQL_IDENTITY_BOOTSTRAP_DOMAIN=test
MEMQL_IDENTITY_BRAND_NAME=Local instance
MEMQL_IDENTITY_REGISTERED_CLIENTS=[{"clientId":"example-client","redirectURIs":["http://127.0.0.1:7421/callback"]}]
CONFIG
if [[ $exists == false ]]; then
    k3d cluster create "$name" --servers 1 --agents 0 --no-lb --api-port 127.0.0.1:0 \
        --image "${LOCAL_K3S_IMAGE:-rancher/k3s:v1.36.4-k3s1}" \
        --k3s-arg '--disable=traefik,servicelb,metrics-server@server:0' \
        --runtime-label "$label=$owner@server:0" --kubeconfig-update-default=false --kubeconfig-switch-context=false \
        ${registry_args[@]+"${registry_args[@]}"} --wait --timeout 4m
    connect
fi
k create namespace "$namespace" --dry-run=client -o yaml | k apply -f -
apply_node_env
k create secret generic identity-signing --from-env-file="$state/identity.env" --dry-run=client -o yaml | k apply --server-side --field-manager=memql-local -f -
k create configmap instance-config --from-env-file="$state/config.env" --dry-run=client -o yaml | k apply -f -

cp -R "$root/deploy/instance" "$tmp/instance"
chmod -R u+w "$tmp/instance"
if [[ -n $pins ]]; then
    # Both deployments use the same development image name in the base.
    # Patch each named container so their individual release pins survive.
    patch_image() {
        local kind=$1 name=$2 container=$3 role=$4 image
        image=$(jq -r --arg role "$role" '.[$role]' "$tmp/pins.json")
        cat <<PATCH
- patch: |-
    apiVersion: apps/v1
    kind: $kind
    metadata:
      name: $name
    spec:
      template:
        spec:
          containers:
          - name: $container
            image: $image
            imagePullPolicy: Always
PATCH
    }
    {
        printf '%s\n' 'apiVersion: kustomize.config.k8s.io/v1beta1' 'kind: Kustomization' "resources: [instance/$profile]" 'patches:'
        patch_image Deployment identity node identity
        patch_image Deployment api node api
        if [[ $profile == dedicated ]]; then patch_image StatefulSet postgres postgres database; fi
    } > "$tmp/kustomization.yaml"
else
    db_image=${DB_IMAGE:-memql-db:16-dev}
    if [[ $profile == dedicated ]]; then
        docker image inspect "$db_image" >/dev/null || fail "build the local Postgres image with make db-image"
        docker save "$db_image" | docker exec -i "$server" ctr -n k8s.io images import - >/dev/null
    fi
    arch=$(k get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}')
    case "$arch" in amd64|arm64) ;; *) fail "unsupported local node architecture" ;; esac
    mkdir "$tmp/image"
    # Built with the workspace and the flags of go that the rules were checked
    # with.
    flags=$(bash -p "$root/scripts/go-flags.sh")
    (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOWORK="$root/go.work" GOFLAGS="$flags" \
        "${GO:-go}" build -trimpath -o "$tmp/image/node" .)
    # The local image uses a non-root binary and standard CA roots. Release images
    # are built separately. Each imported image has its own content-addressed tag.
    cat > "$tmp/image/Dockerfile" <<'DOCKER'
FROM alpine:3.22
COPY --chmod=0555 node /usr/local/bin/memql-node
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/memql-node"]
DOCKER
    digest=$(shasum -a 256 "$tmp/image/node" | cut -c1-16)
    node_image="memql-local-node:$name-$owner-$digest"
    docker build --quiet --platform "linux/$arch" -t "$node_image" "$tmp/image" >/dev/null
    docker save "$node_image" | docker exec -i "$server" ctr -n k8s.io images import - >/dev/null
    docker image rm "$node_image" >/dev/null

    cat > "$tmp/kustomization.yaml" <<KUSTOMIZE
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [instance/$profile]
images:
- name: memql-local-node
  newTag: ${node_image##*:}
KUSTOMIZE
    if [[ $profile == dedicated && $db_image != memql-db:16-dev ]]; then
        [[ $db_image =~ ^[A-Za-z0-9./:_-]+:[A-Za-z0-9._-]+$ ]] || fail "DB_IMAGE must name a tagged local image"
        printf '%s\n' '- name: memql-db' "  newName: ${db_image%:*}" "  newTag: ${db_image##*:}" >> "$tmp/kustomization.yaml"
    fi
fi
k apply -k "$tmp"
k rollout status deployment/identity --timeout=4m
k rollout status deployment/api --timeout=4m
if [[ -n $pins ]]; then
    # Rename on the state filesystem so a subsequent up sees a complete set.
    cp "$tmp/pins.json" "$state/.image-pins.new"
    mv "$state/.image-pins.new" "$state/image-pins.json"
fi
printf 'Instance %s is ready. Kubeconfig %s, namespace %s.\n' "$name" "$KUBECONFIG" "$namespace"
