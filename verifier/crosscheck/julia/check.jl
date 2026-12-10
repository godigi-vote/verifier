# Our published vector file, checked against MITRE's OWN hash function.
#
# THE COMPANION OF ../go/main.go AND THE SAME ARGUMENT. Everything else in
# verifier/ is ours checking ours; this hands the same published file to
# software this project did not write. eg_hash is MITRE's, from
# ElectionGuardVerifier1X, MIT-licensed and credited in ../../../NOTICE, reached
# as ElectionGuardVerifier1X.Hash.eg_hash because the submodule exports it and
# the package does not re-export it.
#
# WHAT IT CANNOT CHECK, counted and named rather than skipped quietly: the `enc`
# cases, whose encoder eg_hash_bigint! is internal and is exercised indirectly
# and completely by the hash cases; the `digest` case, which is raw SHA-256 with
# no reduction and so is not their function; the `parameters` case, for the same
# reason; and a relation naming a case this program skipped, which is why
# reduction-invisible-at-q is skipped rather than failed.
#
# Exit status: 0 agreed, 1 a disagreement, 2 not run.

using ElectionGuardVerifier1X
import JSON

const eg_hash = ElectionGuardVerifier1X.Hash.eg_hash
const FORMAT = "godigi.vote/vectors/1"

if length(ARGS) != 1
    println(stderr, "usage: check.jl <vectors.json>")
    exit(2)
end
if !isfile(ARGS[1])
    println("no vector file at $(ARGS[1]): NOTHING WAS CHECKED")
    exit(2)
end

doc = try
    JSON.parsefile(ARGS[1])
catch e
    println("cannot parse $(ARGS[1]): $e: NOTHING WAS CHECKED")
    exit(2)
end

if get(doc, "format", "") != FORMAT
    println("FAIL: the format is \"$(get(doc, "format", ""))\" and this program reads \"$FORMAT\"")
    exit(1)
end

moduli = doc["moduli"]
checks = 0
failures = 0
skipped = Dict{String,String}()
computed = Dict{String,BigInt}()

"Build one of section 3's three element types out of a part."
function element(p)
    t = p["type"]
    v = p["value"]
    if t == "element"
        return parse(BigInt, v)          # BigInt -> minimal uppercase hex
    elseif t == "counting"
        return parse(Int, v)             # Integer -> decimal string
    elseif t == "string"
        return v                         # AbstractString -> its own bytes
    else
        error("element type \"$t\" is not one of section 3's three")
    end
end

for c in doc["cases"]
    id = c["id"]
    kind = c["kind"]
    if kind == "hash"
        name = c["modulus"]
        if !haskey(moduli, name)
            global checks += 1; global failures += 1
            println("FAIL: $id\n  modulus $name is not declared in moduli")
            continue
        end
        q = parse(BigInt, moduli[name], base = 16)
        args = try
            [element(p) for p in c["parts"]]
        catch e
            global checks += 1; global failures += 1
            println("FAIL: $id\n  $(e.msg)")
            continue
        end
        got = eg_hash(q, args...)
        computed[id] = got
        want = parse(BigInt, c["expect"], base = 16)
        global checks += 1
        if got != want
            global failures += 1
            println("FAIL: $id\n  expected $(uppercase(string(want, base = 16)))",
                    "\n  computed $(uppercase(string(got, base = 16)))")
        end
    elseif kind == "same" || kind == "distinct"
        want_same = kind == "same"
        refs = c["cases"]
        if any(r -> !haskey(computed, r), refs)
            missing_ref = first(filter(r -> !haskey(computed, r), refs))
            skipped[id] = "names $missing_ref, which this program does not compute"
            continue
        end
        first_value = computed[refs[1]]
        bad = false
        for r in refs[2:end]
            if want_same != (first_value == computed[r])
                global checks += 1; global failures += 1
                println("FAIL: $id\n  the named cases are declared to ",
                        want_same ? "collide and do not: $r" : "differ and do not: $r")
                bad = true
                break
            end
        end
        bad || (global checks += 1)
    else
        skipped[id] = "kind $kind, which is not MITRE's hash function"
    end
end

println("$checks checks, $failures failures, $(length(skipped)) skipped, against MITRE's eg_hash")
for id in sort(collect(keys(skipped)))
    println("   skipped $id: $(skipped[id])")
end
if failures > 0
    println("A DISAGREEMENT between this file and software this project did not write.")
    exit(1)
end
println("agreement: MITRE's hash function reproduces every value it can compute here")
