# Blind Provenance Signatures - Specification (draft v2)

> Status: draft for a learning POC. Cryptography in Haskell, image processing in Python.
> Parameters marked **toy** are deliberately insecure so the POC stays tractable.

# 1. Premise

- **Problem:** it is hard to verify the provenance and authenticity of images (e.g. to tell real photos from AI-generated ones). C2PA has issues with robustness (manifests are lost when metadata is stripped), adoption, and privacy (manifests leak metadata).
- **Approach:** instead of detecting or tracing fakes, *sign images whose provenance has been verified*, in a way that hides both the image (from the signer) and the witness (from everyone).
- **Parties:**
  - **Alice** (issuer): a CA-like party whose single public key everybody trusts. She issues signatures on images but must learn nothing about them, and must not be able to link a signature she later sees to the session that produced it.
  - **Bob** (requester): produces an image and wants Alice's signature on it. He must not learn Alice's private key, and must not be able to obtain a signature on an image that was not witnessed.
  - **Charlie** (witness): one of many trusted witnesses (resembling the camera/software that creates an initial C2PA signature). Charlie has no public PKI; only Alice knows which witnesses are trusted. Nobody but Bob (and Charlie) should learn *which* Charlie witnessed the image.
  - **Victor** (verifier): anyone holding Alice's public key.

# 2. Threat model and goals

## 2.1 Security goals

| ID | Goal | Holds against |
|---|---|---|
| G1 | **Issuance soundness:** nobody obtains a valid Alice signature on a message $`m`$ unless a trusted Charlie signed $`m`$. | malicious Bob |
| G2 | **Blindness:** Alice learns nothing about $`m`$ (hence about the image). | malicious Alice (assuming a well-formed RSA modulus, §11) |
| G3 | **Unlinkability:** given a published signature, Alice cannot tell which issuance session produced it. | malicious Alice (except timing, §11) |
| G4 | **Witness anonymity:** Alice and verifiers learn only that *some* member of the trusted witness set signed. | malicious Alice, all verifiers |
| G5 | **Key secrecy:** Bob learns nothing about Alice's private key. | malicious Bob (the key never enters the circuit) |
| G6 | **Robustness (secondary, best-effort):** an image that lost its sidecar can still be checked perceptually. | benign transformations only; not cryptographic |

## 2.2 Trust assumptions

- **Charlie is honest:** witnesses truthfully, never reuses a one-time key, and keeps his key seed secret.
- **Alice's signing key is not compromised.** If it is, the whole system fails, as with any CA.
- **Alice may be malicious *toward privacy*** (G2–G4), which is handled by JKO (§7.3). She can always refuse service; that is out of scope.
- **Bob may be fully malicious.**

## 2.3 Non-goals

- *Truthfulness:* a Charlie can witness a staged scene (C2PA has the same problem).
- *Unforgeability of the perceptual mode* (§11.1).
- Network-level anonymity of Bob toward Alice (use Tor or similar if needed; Alice learning *who* asked is fine because of G3).
- Authentication of Bob to Alice, rate limiting, and abuse prevention. A deployment would add a standard login or token in front of issuance; it doesn't affect G1–G5.

# 3. Notation and primitives

| Symbol | Meaning |
|---|---|
| $`\mathsf{H}(t \,\Vert\, x)`$ | SHA-256 with a 1-byte domain tag $`t`$ (table below) |
| $`\mathsf{trunc}_\ell(y)`$ | first $`\ell`$ bits of $`y`$ |
| $`k`$ | RSA modulus size in bits |
| $`n`$ | length of the signed message digest $`m`$ |
| $`\lambda = 128`$ | Lamport chain-value size, Merkle node size |
| $`h_C`$, $`h_T`$ | heights of Charlie's key tree and of the witness-membership tree |

**Domain tags.** Every hash use gets its own tag so outputs from one context can never be replayed in another.

| Tag | Use |
|---|---|
| `0x00` | Lamport secret-key derivation (PRF) |
| `0x01` | Lamport public value $`\mathsf{pk} = \mathsf{trunc}_\lambda \mathsf{H}(\texttt{01} \Vert \mathsf{sk})`$ |
| `0x02` | Lamport leaf: hash of a full one-time public key |
| `0x03` | Merkle internal node |
| `0x04` | membership leaf (wraps a Charlie root) |
| `0x05` | FDH expansion |
| `0x06` | message digest $`m`$ |
| `0x07` | canonical image hash $`h_I`$ |
| `0x08` | commitment (JKO step) |
| `0x09` | PRG: expanding a seed into a stream (garbling labels, deterministic test keys) |
| `0x0A` | garbling hash (labels and gate index → table rows) |
| `0x0B` | OT key derivation, and the IKNP correlation-robust hash |

Tags `0x09`–`0x0B` are used only outside the circuit, so the circuit-friendliness rule below doesn't apply to them.

**Circuit-friendliness rule.** Every in-circuit hash except the Lamport-leaf hash is a *single* SHA-256 compression: the tag plus the input fits in 447 bits. Merkle nodes are 128 bits, so a node hash takes $`8 + 128 + 128 = 264`$ input bits.

## 3.1 Lamport one-time signatures + Merkle tree (Charlie)

- **Key derivation (stateless storage):** $`\mathsf{sk}_{i,j,b} = \mathsf{trunc}_\lambda\,\mathsf{HMAC}(\mathit{seed}_C, \texttt{00}\|i\|j\|b)`$ for leaf $`i`$, bit position $`j \in [1,n]`$, bit $`b \in \{0,1\}`$. This is the PRF idea from the Goldreich/Katz-Lindell stateless tree scheme: Charlie stores only $`\mathit{seed}_C`$ (plus the tree, or recomputes it).
- $`\mathsf{pk}_{i,j,b} = \mathsf{trunc}_\lambda \mathsf{H}(\texttt{01} \| \mathsf{sk}_{i,j,b})`$.
- **Leaf:** $`L_i = \mathsf{trunc}_{128}\mathsf{H}(\texttt{02} \| \mathsf{pk}_{i,1,0} \| \mathsf{pk}_{i,1,1} \| \dots \| \mathsf{pk}_{i,n,0} \| \mathsf{pk}_{i,n,1})`$.
- **Tree:** a binary Merkle tree of height $`h_C`$ over $`L_0 \dots L_{2^{h_C}-1}`$, with node $`= \mathsf{trunc}_{128}\mathsf{H}(\texttt{03}\|\text{left}\|\text{right})`$. The root is $`R_C`$.
- **Sign** $`m`$ with the next unused leaf $`i_C`$: $`\sigma_C = \big(i_C,\ (\mathsf{sk}_{i_C,j,m_j})_j,\ (\mathsf{pk}_{i_C,j,1-m_j})_j,\ \pi_C\big)`$, where $`\pi_C`$ is the authentication path from $`L_{i_C}`$ to $`R_C`$. **Charlie keeps a counter and never reuses a leaf.**
- **Verify:** recompute $`\mathsf{pk}_{i,j,m_j}`$ from the revealed secrets, recompute $`L_i`$ and then the root, and compare with $`R_C`$. No explicit per-bit comparisons are needed: any wrong value changes the root.

## 3.2 Witness-membership tree (Alice)

- Each trusted Charlie registers $`R_C`$ with Alice (authenticated, out of band).
- **Leaves:** $`\ell_C = \mathsf{trunc}_{128}\mathsf{H}(\texttt{04}\|R_C)`$, padded with random dummy leaves to $`2^{h_T}`$ so the tree does not reveal how many witnesses exist.
- Alice publishes the **root $`T`$** with an epoch number in an append-only public list. She may publish the whole tree, since the leaves are pseudorandom and identify nobody, and she gives each Charlie its path $`\pi_T`$.
- Revocation: remove a leaf and publish a new epoch.

## 3.3 RSA-FDH blind signature (Alice)

- **Keygen:** primes $`p, q`$ with $`p \equiv q \equiv 2 \pmod 3`$ (so $`\gcd(3, \varphi(N)) = 1`$), $`N = pq`$ of $`k`$ bits, $`e = 3`$, $`d = e^{-1} \bmod \mathrm{lcm}(p-1, q-1)`$. Public key $`(N, e)`$.
- **FDH:** $`\mathsf{FDH}_N(m)`$ = the first $`k-1`$ bits of $`\mathsf{H}(\texttt{05}\|m\|\texttt{00}) \,\|\, \mathsf{H}(\texttt{05}\|m\|\texttt{01}) \,\|\, \cdots`$, read as a big-endian integer. Since it has $`k-1`$ bits, it is always $`< N`$ and needs no modular reduction.
- **Signature:** $`\sigma = \mathsf{FDH}_N(m)^d \bmod N`$. **Verify:** $`\sigma^3 \equiv \mathsf{FDH}_N(m) \pmod N`$.
- **Blinding (Chaum):** pick $`r \in \mathbb{Z}_N^*`$ and send $`m' = \mathsf{FDH}_N(m)\cdot r^3`$. Alice returns $`s' = m'^d = \sigma \cdot r`$, and Bob unblinds $`\sigma = s' \cdot r^{-1}`$ (§10.4).

## 3.4 Garbled circuits, OT, commitment

- **Garbling:** Yao with point-and-permute and free-XOR, using **half-gates** (Zahur-Rosulek-Evans, EUROCRYPT 2015: two ciphertexts, 32 bytes, per AND gate). The classic four-row tables (64 bytes per AND) are also implemented, for comparison. All randomness (the global $`\Delta`$ and every wire label) is derived from one seed via a PRG, so the garbling can be *re-generated and checked* (required by JKO).
- **OT:** a discrete-log 1-out-of-2 OT whose receiver privacy holds against a *malicious* sender, e.g. Chou-Orlandi "Simplest OT" in a Schnorr group. Alice is the sender, Bob the receiver; one OT per Bob input bit. **All of Alice's OT randomness is derived from her garbling seed**, so that Bob can replay her side of the OT in the JKO check (§7.2 step 5).
- **OT extension:** IKNP (128 base OTs, then only symmetric crypto per OT) **with the Keller-Orsini-Scholl consistency check** (KOS15, CRYPTO 2015). Plain IKNP is only semi-honest. A malicious Bob who uses inconsistent choice bits across the IKNP matrix columns can learn Alice's IKNP secret bit by bit, testing each guess against the garbled tables. From that secret he gets both labels of his input wires, hence the free-XOR offset $`\Delta`$, and can forge the $`v = 1`$ output labels, which breaks G1. The KOS check (a random linear combination of the rows, verified in $`\mathrm{GF}(2^{128})`$) costs one extra round and about 170 extra OTs.
- **Commitment:** $`\mathsf{Com}(x; \rho) = \mathsf{H}(\texttt{08}\|\rho\|x)`$ with a random 256-bit $`\rho`$. Hiding and binding in the random-oracle model.

## 3.5 Image functions (Python)

- **Canonical pixels:** `"PXL1" ‖ u32 width ‖ u32 height ‖ u8 channels ‖ raw 8-bit RGB, row-major`. Hashing *decoded pixels* rather than file bytes means stripping metadata or re-encoding losslessly does not break the strong mode.
- $`h_I = \mathsf{H}(\texttt{07}\,\|\,\text{canonical pixels of } I)`$.
- **Fingerprint:** $`f = \mathsf{pHash}(I)`$, 64 bits (Python `imagehash`), with Hamming threshold $`\tau`$ calibrated in the POC (starting point $`\tau \approx 10`$; calibrated value $`\tau = 12`$, see §15). See §12.1 for alternatives. $`f`$ never enters the circuit, so the choice of fingerprint does not affect circuit cost.
- **Signed message:** $`m = \mathsf{trunc}_n \mathsf{H}(\texttt{06}\|h_I\|f)`$. A single signature covers both the exact binding (primary) and the perceptual binding (secondary).

## 3.6 Parameter profiles

| | `dev` | `poc` | `full` |
|---|---|---|---|
| RSA $`k`$ | 128 (**toy**) | 512 (**toy**) | 2048 |
| digest $`n`$ | 32 (**toy**) | 128 (collisions at $`2^{64}`$, **toy**) | 256 |
| $`h_C`$ (signatures per Charlie key) | 4 (16) | 16 (65 536) | 20 (≈1M) |
| $`h_T`$ (witness slots) | 2 | 10 | 16 |
| Purpose | debug the whole pipeline in seconds | the demo | reference only |

# 4. Setup

1. Alice generates the RSA key (§3.3) and publishes $`(N, e)`$.
2. Each Charlie picks $`\mathit{seed}_C`$, builds the key tree, and registers $`R_C`$ with Alice.
3. Alice builds the membership tree, publishes $`(T, \text{epoch})`$ and the circuit description $`\mathcal{C}_{N,T}`$ (§7.1), and sends each Charlie its $`\pi_T`$.
   > **Circuit description** means the exact gate-level netlist of $`\mathcal{C}_{N,T}`$: every wire and every XOR/AND/INV gate, in a fixed order, with which input wires belong to Bob and which are outputs. The constants $`N`$ and $`T`$ are hard-wired as constant wires. It is produced by a published, deterministic generator program from (profile, $`N`$, $`T`$), so anyone can rebuild it and compare hashes. Bob needs it to know which input wires are his (for the OTs) and to regenerate the garbling from Alice's seed in the JKO check (§7.2 step 5). The netlist changes only when $`T`$ changes, i.e. once per epoch.
   >
   > **Implementation note:** the POC folds the constants into the gate structure instead of emitting constant wires. For example, an AND with a 0 bit of $`N`$ disappears, and comparing with a 0 bit of $`T`$ becomes an INV gate. $`N`$ and $`T`$ therefore never appear as wires, but the netlist and its hash still change whenever either one changes, so Bob's check is unaffected.

# 5. Witnessing (Charlie ↔ Bob)

1. Bob produces image $`I`$ under Charlie's observation, or Charlie produces it for Bob.
2. Charlie computes $`h_I`$, $`f`$ and $`m`$ (§3.5) himself. He does not accept values supplied by Bob.
3. Charlie Lamport-signs $`m`$ with the next leaf and sends Bob, over a private channel: $`(h_I, f, m, \sigma_C, i_T, \pi_T)`$.
   - $`\sigma_C = (i_C, \text{revealed secrets}, \text{complementary halves}, \pi_C)`$ as in §3.1, i.e. it **includes** Charlie's leaf index $`i_C`$ and authentication path $`\pi_C`$.
   - $`i_T, \pi_T`$ are Charlie's position and path in Alice's membership tree. They are the same for every image Charlie signs within an epoch.

# 6. Overview of issuance

```
Bob                                         Alice
 r <- Z_N*, expect m' = FDH(m)*r^3 mod N      garble C_{N,T} from seed
                    <-- OT: labels for Bob's inputs ---
                    <-- garbled tables (streamed) -----
 evaluate as tables arrive -> output labels Z
                    --- c = Com(Z; rho) ------------->
                    <-- seed ------------------------
 regenerate & check circuit + OT transcript;
 decode Z with seed; check == (1, m')
                    --- open (Z, rho) --------------->
                                            check c, decode Z -> (v=1, m')
                    <-- s' = m'^d mod N -------------
 sigma = s' * r^-1 mod N; check sigma^3 = FDH(m)
```

# 7. Blind issuance (Bob ↔ Alice)

## 7.1 The circuit $`\mathcal{C}_{N,T}`$

**Public constants:** $`N, T`$, and the profile parameters. **Alice has no private inputs** (her key $`d`$ is used outside the circuit).

**Bob's private inputs:**

| Input | What it is | Bits (`poc`) |
|---|---|---|
| $`m`$ | the message digest Charlie signed, $`\mathsf{trunc}_n\mathsf{H}(\texttt{06}\Vert h_I\Vert f)`$ | 128 |
| $`s_1..s_n`$ | from $`\sigma_C`$: the revealed Lamport secrets $`\mathsf{sk}_{i_C,j,m_j}`$, one 128-bit preimage per message bit | $`n\lambda`$ = 16 384 |
| $`q_1..q_n`$ | from $`\sigma_C`$: the public values of the *unrevealed* halves, $`\mathsf{pk}_{i_C,j,1-m_j}`$, needed to rebuild Charlie's whole one-time public key | $`n\lambda`$ = 16 384 |
| $`i_C`$ | from $`\sigma_C`$: which leaf (one-time key) of Charlie's tree was used | 16 |
| $`\pi_C`$ | from $`\sigma_C`$: sibling hashes from that leaf up to Charlie's root $`R_C`$ | 2 048 |
| $`i_T`$ | Charlie's position in Alice's membership tree | 10 |
| $`\pi_T`$ | sibling hashes from Charlie's membership leaf up to $`T`$ | 1 280 |
| $`r`$ | Bob's secret blinding factor | 512 |
| **total** (= number of OTs) | | **≈ 36 800** |

**Computation:**

1. For each $`j`$: $`a_j = \mathsf{trunc}_\lambda \mathsf{H}(\texttt{01}\|s_j)`$, and $`(\mathsf{pk}_{j,0}, \mathsf{pk}_{j,1}) = m_j\ ?\ (q_j, a_j) : (a_j, q_j)`$, computed with a multiplexer.
2. $`L = \mathsf{trunc}_{128}\mathsf{H}(\texttt{02}\|\mathsf{pk}_{1,0}\|\mathsf{pk}_{1,1}\|\dots)`$.
3. $`R_C = \mathsf{MerkleRoot}(L, i_C, \pi_C)`$. At each level, $`i_C`$'s bit selects left/right with a multiplexer.
4. $`\ell = \mathsf{trunc}_{128}\mathsf{H}(\texttt{04}\|R_C)`$ and $`v = [\mathsf{MerkleRoot}(\ell, i_T, \pi_T) = T]`$.
5. $`x = \mathsf{FDH}_N(m)`$; $`y = x \cdot r \cdot r \cdot r \bmod N`$ (three modular multiplications by the public constant $`N`$).
6. **Output** $`(v,\ v\ ?\ y : 0)`$: $`k+1`$ output wires.

## 7.2 Issuance protocol

1. **Blinding.** Bob samples $`r \leftarrow \mathbb{Z}_N^*`$ and locally computes the expected $`m' = \mathsf{FDH}_N(m)\, r^3 \bmod N`$.
2. **Garble.** Alice samples a fresh seed and garbles $`\mathcal{C}_{N,T}`$ deterministically from it. She never sends decoding information.
3. **OT, then tables.** For each of Bob's input bits, Alice and Bob run an OT; Bob receives the label for his bit. Alice then streams the garbled tables.
   > **Implementation note:** the OTs come before the tables so that Bob can evaluate each table as it arrives and keep only a running hash of the table stream for step 5(a), instead of buffering the whole garbling (≈ 50 MB in `dev`, ≈ 320 MB in `poc`, §13.1). The order doesn't affect security: Alice has no inputs to the circuit, and every JKO check (step 5) happens after both.
4. **Evaluate and commit.** Bob evaluates and obtains output labels $`Z`$. He sends $`c = \mathsf{Com}(Z; \rho)`$. **Alice receives only this closed commitment.** If evaluation fails (for example, a table doesn't decrypt), Bob sets $`Z`$ to random bytes and continues exactly as normal. His behavior before step 6 must not depend on his inputs (§10.3).
5. **Open the garbling.** Alice sends the seed. Bob regenerates the garbled circuit from the seed and the *published* $`\mathcal{C}_{N,T}`$ for the *current published* $`T`$. He checks that (a) the tables are byte-identical to those he received (compared by hashing both streams), and (b) Alice ran every OT honestly: he replays her side of the OT from the seed (which also fixes her OT randomness), the regenerated labels and the messages he sent himself, and requires each message she sent to match byte for byte. He then decodes $`Z`$ and checks that it equals $`(1, m')`$. Any failure means abort, and Bob reveals nothing.
   > **Implementation note:** check (b) originally read "every OT label he received equals the regenerated label for his bit". That alone leaks: an Alice who corrupts only the 1-label of wire $`i`$ makes Bob abort exactly when his bit $`i`$ is 1, so the abort reveals the bit (a *selective-failure* attack on G2). Replaying the whole OT checks *both* labels offered in every OT, so whether Bob aborts no longer depends on his inputs. This is the committed-OT property that JKO requires. Revealing the OT randomness costs Alice nothing, because the seed already reveals every label.
6. **Open the commitment.** Bob sends $`(Z, \rho)`$. Alice checks $`c`$, decodes $`Z`$ using her labels, and requires $`v = 1`$, yielding $`m'`$.
7. **Sign.** Alice returns $`s' = m'^d \bmod N`$.
8. **Unblind.** Bob computes $`\sigma = s' \cdot r^{-1} \bmod N`$ and checks $`\sigma^3 \equiv \mathsf{FDH}_N(m)`$; if the check fails, Alice misbehaved.

## 7.3 Why the JKO steps are safe

This is the Jawurek-Kerschbaum-Orlandi (CCS 2013) "zero knowledge from garbled circuits" pattern. It is applicable precisely because Alice has no secret inputs to the circuit, so revealing her seed costs her nothing.

- Bob commits *before* the seed is revealed, because once he knows the seed he could forge any output label.
- Alice reveals the seed *before* Bob opens, so a malicious Alice who garbled a different circuit (for example, one that outputs $`m`$ instead of $`m'`$), or who corrupted an OT label (a selective-failure attack), is caught before learning anything. For the selective-failure case this needs check (b) to cover both OT messages, not only the one Bob received (§7.2 step 5); otherwise the abort itself would reveal Bob's bit.

# 8. Distribution

Bob may publish either or both of the following.

- **Primary, strong:** the original $`I`$ with a sidecar file $`S = \{\mathtt{ver}, f, \sigma\}`$, which is 8 + 64 + $`k`$ bits. ($`h_I`$ is recomputed from $`I`$.)
- **Secondary, robust:** $`I_w = \mathsf{Embed}(I, P)`$ with watermark payload $`P = \mathtt{ver} \| h_I \| f \| \sigma`$, which is 8 + 256 + 64 + $`k`$ bits: 840 bits in `poc`, 2 376 in `full`. $`I_w`$'s own pixels differ from $`I`$, so with single-pass issuance $`I_w`$ verifies only at the perceptual level. Two-pass issuance (§8.2) also gives $`I_w`$ an exact sidecar.

To blunt timing correlation (§11.4), Bob should wait a random delay before publishing.

## 8.1 How the two modes coexist

Enabling the robust mode doesn't affect the strong mode for the **original** $`I`$: $`I`$ plus its sidecar always verifies EXACT. But the **watermarked** $`I_w`$ can never verify EXACT, even with the sidecar attached. Its pixels differ from $`I`$, so its hash differs from the signed $`h_I`$.

This can't be fixed by signing $`\mathsf{H}(I_w)`$ instead, because $`I_w`$ contains $`\sigma`$: the signature would have to sign itself.

So with a single issuance, the copy that actually circulates (most likely $`I_w`$) gets only PERCEPTUAL. The protocol therefore has two issuance options:

| Option | What it produces | Cost |
|---|---|---|
| **Single-pass** (default) | $`I`$ + sidecar → EXACT; $`I_w`$ → PERCEPTUAL | 1 Charlie leaf, 1 issuance |
| **Two-pass** (§8.2) | $`I`$ + sidecar → EXACT; $`I_w`$ + its own sidecar → EXACT; $`I_w`$ alone → PERCEPTUAL | 2 Charlie leaves, 2 issuances (twice the circuit and OT cost) |

With single-pass, Bob publishes $`I`$ + sidecar where exactness matters (an archive, a news desk), and $`I_w`$ where robustness matters (social media). Two-pass is for when the watermarked copy itself must also verify EXACT.

## 8.2 Two-pass issuance

The idea: the first signature goes *inside* the watermark, and a second signature covers the hash of the watermarked image.

1. **First pass.** Charlie witnesses $`I`$ and signs $`m_1 = \mathsf{trunc}_n\mathsf{H}(\texttt{06}\|h_I\|f)`$ as in §5. Bob runs issuance (§7.2) and obtains $`\sigma_1`$.
2. **Charlie embeds.** Bob sends $`\sigma_1`$ to Charlie. Charlie checks $`\sigma_1^3 \equiv \mathsf{FDH}_N(m_1)`$ and then computes, himself:
   - the watermarked image $`I_w = \mathsf{Embed}(I, P)`$, with $`P = \mathtt{ver}\|h_I\|f\|\sigma_1`$;
   - its pixel hash $`h_{I_w} = \mathsf{H}(\texttt{07}\|\text{canonical pixels of } I_w)`$.

   Charlie embeds instead of only checking Bob's $`I_w`$ because the watermarking code uses floating point, and its output can differ by a rounding step across machines or library versions. Charlie still witnesses every pixel he signs.
3. **Second witness signature.** Charlie signs $`m_2 = \mathsf{trunc}_n\mathsf{H}(\texttt{06}\|h_{I_w}\|f)`$ with a **new leaf**, and returns $`I_w`$ and the new signature to Bob. $`f`$ is still the fingerprint of the original $`I`$, the same value that is inside $`P`$.
4. **Second pass.** Bob runs issuance again on $`m_2`$, with a fresh blinding factor $`r_2`$, and obtains $`\sigma_2`$.
5. **Publish.**
   - $`I`$ with sidecar $`\{\mathtt{ver}, f, \sigma_1\}`$ verifies EXACT, because $`m_1`$ covers $`h_I`$. The first signature does double duty: it is both the original's sidecar and the watermark payload.
   - $`I_w`$ with sidecar $`\{\mathtt{ver}, f, \sigma_2\}`$ verifies EXACT, because $`m_2`$ covers $`h_{I_w}`$.
   - $`I_w`$ with no sidecar, or after any modification, verifies PERCEPTUAL via $`\sigma_1`$ (§9).

   The $`\mathtt{ver}`$ byte records which option was used.

**Privacy.** Each pass is an ordinary blind issuance, so Alice learns neither $`m_1`$ nor $`m_2`$, and can't link either signature to its session. She can probably tell, from timing, that two back-to-back sessions came from the same Bob. That reveals nothing she wouldn't learn from one session, since $`\sigma_1`$ and $`\sigma_2`$ are publicly linked by the image anyway.

**Requirements.** Charlie must keep $`I`$ (or the canonical pixels) until the second pass, and must be able to run the watermark embedder. Bob should store $`I_w`$ losslessly (PNG), because any re-encoding changes $`h_{I_w}`$.

# 9. Verification (Victor)

Verification reports one of three results: **EXACT**, **PERCEPTUAL**, or **NONE**.

**Strong check** (image $`I'`$ plus sidecar $`S`$):

1. Compute $`h = \mathsf{H}(\texttt{07}\|\text{canonical pixels}(I'))`$ and $`m = \mathsf{trunc}_n\mathsf{H}(\texttt{06}\|h\|f)`$.
2. If $`\sigma^3 \equiv \mathsf{FDH}_N(m) \pmod N`$, the result is **EXACT**: these exact pixels were witnessed.

**Robust check** (image $`I'`$ only, or a strong check that failed):

The watermark extractor only works if the image has its original geometry: the same size and orientation it had when embedded (§12.2). The verifier doesn't know what happened to $`I'`$, so it guesses. A wrong guess yields random bits, and the RSA signature check tells the verifier whether a guess was right.

1. Build a list of candidate corrections $`g_1, g_2, \dots`$: identity first, then "resize to $`W \times H`$" for common original resolutions with $`I'`$'s aspect ratio, then small rotations, then the seven other orientations (rotations by 90°, 180°, and 270°, and the four flips).
2. For each candidate $`g`$, in order:
   1. $`J \leftarrow g(I')`$, the image with the guessed correction applied.
   2. $`P \leftarrow \mathsf{Extract}(J, |P|)`$, then parse $`P`$ as $`(\mathtt{ver}, h_I, f, \sigma)`$.
   3. $`m \leftarrow \mathsf{trunc}_n\mathsf{H}(\texttt{06}\|h_I\|f)`$, the message rebuilt from the extracted fields.
   4. If $`\sigma^3 \equiv \mathsf{FDH}_N(m) \pmod N`$, the payload is genuine: keep $`(J, h_I, f)`$ and go to step 3. Otherwise try the next candidate.
3. If no candidate verifies, the result is **NONE**. Otherwise compute $`f' = \mathsf{pHash}(J)`$. If $`\mathrm{Hamming}(f, f') \le \tau`$, the result is **PERCEPTUAL**: this image looks like an image that was witnessed. If not, the result is **NONE**; the watermark is genuine, but it was copied onto a different-looking image.

Garbage bits from a wrong guess essentially never verify, because that would mean forging an RSA signature. So the search has no false positives, only a cost, which is the number of extractions (§12.3).

**PERCEPTUAL is a strictly weaker claim** than EXACT (§11.1), and any user interface must display it differently.

# 10. Design rationale

## 10.1 Why each construction sits where it does

| Construction | Role | Why here |
|---|---|---|
| Lamport + Merkle | Charlie's signature | Verifying it only takes hashing, which is the cheapest kind of statement to prove in a garbled circuit. Charlie signs outside the circuit, so one-time-key state is his own problem. |
| RSA (Chaum blind, FDH) | Alice's signature | Unlinkable, stateless, small (fits in a watermark), and signing happens **outside** the circuit. Only the cheap $`e=3`$ side appears in the circuit. |
| Yao GC (+ JKO) | proves "the blinded value $`m'`$ is well-formed and backed by a trusted witness" | a general-purpose proof for non-algebraic statements (SHA-256) |
| DL-based OT | delivers Bob's input labels | standard |

**Rejected alternatives:**

- **RSA signing inside the circuit** (draft v1). A $`k`$-bit secret exponent means about $`1.5k`$ modular multiplications, i.e. tens of billions of AND gates at $`k = 2048`$.
- **Merkle-Lamport for Alice.** The leaf index links each signature to its session, which breaks G3.
- **Goldreich/Katz-Lindell stateless tree for Alice.** It would be unlinkable (the path is chosen by the hidden message), but the circuit would have to derive about $`3n`$ one-time keys for each of $`n`$ levels from Alice's PRF key. That is ~$`10^5`$ SHA-256 calls, ~$`10^9`$ AND gates, and megabyte-sized signatures. Also, the PRF key would become a secret circuit input, which rules out JKO.
- **Stateless tree for Charlie.** Signing is fine, but the circuit would have to verify $`n`$ chained one-time signatures, about 750M AND gates. A single tall Merkle tree costs one compression per level.
- **RSA certificates on Charlie keys** (Alice signs $`R_C`$; the circuit verifies the certificate). This is feasible because verification with $`e = 3`$ is two modular multiplications, but it costs about 3M AND gates at $`k=512`$ (more at 2048) against about 0.2M for a 10-level membership path. Certificates also make revocation hard: the circuit would need a non-membership proof against a revocation list. Membership trees revoke by simply leaving a leaf out.

## 10.2 FDH and $`r^3`$

- **FDH:** textbook RSA is malleable ($`\sigma_1\sigma_2`$ is a signature on $`m_1 m_2`$) and existentially forgeable (pick $`\sigma`$, set $`m = \sigma^3`$). Hashing into the whole of $`\mathbb{Z}_N`$ removes the algebraic structure. Chaum-RSA-FDH is a provably secure blind signature under the one-more-RSA-inversion assumption (Bellare-Namprempre-Pointcheval-Semanko 2003).
- **$`r^3`$ is the blinding factor.** Because $`x \mapsto x^3`$ is a permutation of $`\mathbb{Z}_N^*`$ when $`\gcd(3,\varphi(N))=1`$, a uniform $`r`$ makes $`r^3`$ and therefore $`m'`$ uniform, so $`m'`$ hides $`m`$ perfectly. $`e = 3`$ instead of 65537 cuts the circuit from 17 modular multiplications to 2. With FDH, $`e = 3`$ is safe; the known $`e=3`$ pitfalls involve unpadded *encryption* and sloppy PKCS#1 v1.5 signature parsing.
- **Why $`r^3`$ is computed *inside* the circuit:** if Bob supplied an arbitrary multiplier $`t`$, he would choose $`t = \mathsf{FDH}(m^*)\cdot\mathsf{FDH}(m)^{-1}\cdot r^3`$. Alice would then sign $`\mathsf{FDH}(m^*)\,r^3`$, handing Bob a signature on an unwitnessed $`m^*`$.

## 10.3 The commitment in step 4

Alice receives the **closed** commitment. Bob must be bound to his output *before* learning the seed, because the seed reveals all labels. The commitment must be *hiding* so a cheating Alice learns nothing (not even "evaluation failed") before Bob has checked her garbling. This is also why Bob commits to random junk on failure.

## 10.4 Unblinding: "division" mod $`N`$

$`s' \cdot r^{-1}`$ means multiplying by the modular inverse of $`r`$, which exists because $`\gcd(r, N) = 1`$. It is computed with the extended Euclidean algorithm, $`O(\log N)`$ steps:

```haskell
egcd :: Integer -> Integer -> (Integer, Integer, Integer)   -- (g, x, y) with a*x + b*y = g
egcd a 0 = (a, 1, 0)
egcd a b = let (g, x, y) = egcd b (a `mod` b) in (g, y, x - (a `div` b) * y)

modInv :: Integer -> Integer -> Maybe Integer
modInv a n = case egcd a n of (1, x, _) -> Just (x `mod` n); _ -> Nothing
```

Correctness: $`s' r^{-1} = (\mathsf{FDH}\cdot r^3)^d r^{-1} = \mathsf{FDH}^d\, r^{3d}\, r^{-1} = \sigma \cdot r \cdot r^{-1} = \sigma`$, using $`r^{3d} \equiv r`$.

Toy example with $`N = 55`$, $`e = 3`$, $`d = 27`$ (check: $`3 \cdot 27 = 81 \equiv 1 \bmod 40`$), $`\mathsf{FDH} = 7`$, $`r = 2`$:

1. $`m' = 7 \cdot 8 = 56 \equiv 1`$.
2. $`s' = 1^{27} = 1`$.
3. $`r^{-1} = 28`$, since $`2 \cdot 28 = 56 \equiv 1`$.
4. $`\sigma = 28`$. Check: $`28^3 = 21952 \equiv 7 \pmod{55}`$ ✓.

## 10.5 Publishing $`T`$ doesn't defeat the purpose of Alice

Alice exists so that verifiers trust **one key** instead of a list of witnesses (which hides Charlie), so that **she** curates and revokes witnesses, and so that issuance is **unlinkable**.

$`T`$ is a commitment to the witness set. Its leaves are pseudorandom hashes of Charlie roots that never appear in any signature or sidecar. Revealing it tells nobody who the witnesses are.

Publishing $`T`$ is in fact **required**. If $`T`$ were private, a malicious Alice could garble a session with a $`T'`$ containing only Charlie X, and learn from success or failure whether Bob's witness is X (a *partitioning attack*). Bob therefore checks in step 5 that the circuit used the publicly logged $`T`$.

By contrast, publishing the Charlie *public keys* as a list would remove the need for Alice for G4, because Charlie could then just use a ring signature. Even then you would lose curation, revocation, and the single trust anchor.

# 11. Known limitations

1. **Perceptual forgery and the copy attack.** pHash is not collision-resistant (practical adversarial collisions exist for pHash and for Apple's NeuralHash). The watermark is public and copyable. Anyone can take $`P`$ from a signed image, embed it into a different image tuned to have a pHash within $`\tau`$ of $`f`$, and obtain **PERCEPTUAL**. Only **EXACT** is cryptographically meaningful.
2. **Alice compromise** breaks everything (mitigations: threshold RSA, key rotation, a transparency log of issuance counts; all out of scope). **Charlie compromise** affects only images that Charlie signs. The anonymity set is the number of real witnesses in $`T`$, so a small set means weak G4.
3. **Malformed modulus.** If a malicious Alice uses an $`N`$ where $`3 \mid \varphi(N)`$, cubing is not a permutation and $`m'`$ leaks a few bits, which could be used for tagging. The POC assumes $`N`$ is well-formed; known fixes are ZK proofs of a well-formed modulus. Key-tagging (a distinct key per Bob) is prevented because Bob verifies $`\sigma`$ against the single published key.

   *How it works.* Blindness rests on $`r^3`$ being uniform in $`\mathbb{Z}_N^*`$, which holds only when cubing is a permutation. Suppose Alice picks a prime $`p \mid N`$ with $`p \equiv 1 \pmod 3`$. The cubes then form a subgroup of index 3 in $`\mathbb{Z}_p^*`$, and the cubic character $`\chi(x) = x^{(p-1)/3} \bmod p`$ (one of the three cube roots of 1) labels its cosets. Since $`\chi(r^3) = 1`$, Alice learns $`\chi(m') = \chi(\mathsf{FDH}_N(m))`$ from what she decodes in step 6. When a signed image is later published, she computes $`\chi(\mathsf{FDH}_N(m))`$ for it and keeps only the sessions in the same class. With $`t`$ such primes there are $`3^t`$ classes, so each session leaks $`t \log_2 3`$ bits: about 1.6 bits for one bad prime of a two-prime $`N`$, 3.2 bits for two, and more for a multi-prime $`N`$ (for example about 13 bits with eight 256-bit primes, too large for ECM to find). The leak is about the session's own $`m`$; repeated sessions don't add up to more about one image. The adversary scenario `alice-malformed-modulus` demonstrates it.

   *Why Bob notices only afterwards.* $`N`$ looks like any $`k`$-bit modulus, and the JKO checks pass, because Alice garbles the correct circuit for the published $`N`$. Bob can't test whether $`m'`$ is a cube himself, since cubic residuosity mod $`N`$ is believed hard to decide without the factors. He learns of the problem only in step 8, after opening his commitment. No $`d`$ exists, so Alice can take a cube root of $`m'`$ only when $`m'`$ is a cube (probability $`3^{-t}`$). Otherwise her $`s'`$ (step 7) fails Bob's check $`\sigma^3 \equiv \mathsf{FDH}_N(m)`$, or she aborts and blames the network. Either way she already holds $`m'`$.

   *Practicality.* Low. The same key serves every Bob, so the attack can't be targeted, and it makes a fraction $`1 - 3^{-t}`$ of all issuances fail. Users would notice within a few sessions, and more bits mean more failures. The first sessions still leak, though, so blindness (G2, G3) holds only for an honestly generated $`N`$. Unforgeability (G1) doesn't depend on it.

   *Possible fixes*, in order of fit for this protocol:
   - **Prove that cubing is a permutation** (Goldberg, Reyzin, Sagga, and Baldimtsi, *Efficient Noninteractive Certification of RSA Moduli and Beyond*, 2019). Alice publishes, with her key, cube roots $`x_i`$ of points $`y_i \in \mathbb{Z}_N^*`$ derived by hashing $`N`$ (Fiat-Shamir). If $`3 \mid \varphi(N)`$, each $`y_i`$ has a cube root with probability at most $`1/3`$, so about 81 points give $`2^{-128}`$ soundness. Anyone checks $`x_i^3 = y_i`$, $`\gcd(y_i, N) = 1`$, that $`N`$ has no small prime factors, and that it isn't a perfect power. Bob checks this once before his first issuance, which moves detection to before step 6. It needs only RSA operations, so it is the recommended fix.
   - **A prime $`e > N`$.** Then $`\gcd(e, \varphi(N)) = 1`$ automatically, and anyone checks that $`e`$ is prime. It doesn't suit this protocol: the circuit must compute $`r^e`$ itself (§10.2), and a $`k`$-bit $`e`$ costs about $`k`$ modular multiplications in the circuit instead of 2.
   - **A general proof that $`N`$ is well-formed**, for example a product of two safe primes (Camenisch-Michels). It is stronger, but far heavier than needed.
   - **Trusted key generation or an auditor** who checks $`p`$ and $`q`$ privately. This moves the trust rather than removing it.
   - **Detection only**, the POC's current state: Bob's unblinding check flags a bad key after a few sessions, but the bits from those sessions have leaked.
4. **Timing and epochs.** Alice sees *when* sessions occur; publishing right after issuance links Bob to the image by timing. Each epoch change of $`T`$ also slightly partitions the population, so keep epochs coarse.
5. **Charlie key exhaustion and state:** see §13.3.

# 12. Fingerprinting and watermarking

## 12.1 Fingerprint options (secondary mode only)

| | pHash (64 bit) | PDQ (Meta, 256 bit) | SIFT / SURF / ORB |
|---|---|---|---|
| Output | fixed 64-bit hash | fixed 256-bit hash | *variable set* of keypoints with descriptors (SIFT 128 floats, SURF 64 floats, ORB 256 bits each), typically hundreds per image |
| Comparison | Hamming ≤ τ | Hamming ≤ ~31 | nearest-neighbour + ratio test + RANSAC; accept if enough geometric inliers |
| JPEG / resize / brightness | good | good | good |
| Rotation / crop | poor (beyond a few degrees or ~10–20% crop) | 90° rotations and flips via cheap "dihedral" variants; small rotations poor | **excellent** (designed for it) |
| Size | 8 B | 32 B | tens of KB, far over watermark capacity |
| Tamper sensitivity | low | low | **very low:** local features still match after splicing or object removal, so a tampered image passes |
| Licensing | free | free | SIFT free (patent expired 2020); SURF patented (OpenCV `nonfree`); ORB free |

**Recommendation:** pHash for the POC, PDQ as an upgrade. Local-feature methods are better at *re-finding* an image than at *vouching* for it. They are too large to carry in the watermark, and the sidecar case is already covered exactly by $`h_I`$. Note the bootstrap problem too: you would need the watermark to get the keypoints, but the keypoints to undo the geometry before extracting the watermark.

## 12.2 Watermark libraries

Sources:
- **`blind_watermark`:** its source code (`bwm_core.py`, `att.py`, `recover.py`, `examples/example_str.py`).
- **`invisible-watermark`:** its source code (`imwatermark/maxDct.py`, `dwtDctSvd.py`, `watermark.py`) and the README's attack table (1920×1080 image, 64-bit payload).
- **TrustMark:** its README, FAQ, and paper (arXiv 2311.18297).

| | `blind_watermark` | `invisible-watermark` (ShieldMnt) | TrustMark (Adobe) |
|---|---|---|---|
| Method | Haar DWT → 4×4 blocks of the half-resolution band → DCT → SVD; quantise the top singular value; **all 3 YUV channels**; block order shuffled by a seed | `dwtDct` (default): same DWT and 4×4 blocks, quantise the largest non-DC DCT coefficient. `dwtDctSvd`: quantise the top singular value (≈ `blind_watermark` without shuffling). **U channel only** by default. `rivaGan`: learned, 32 bits only | learned: GAN-trained encoder, ResNet decoder; residual computed at 256×256 then upscaled |
| Payload | up to $`\lfloor H/8\rfloor\cdot\lfloor W/8\rfloor`$ bits, repeated cyclically; 1080p gives 32 400, so 840 bits repeat ~38× per channel | same block count and cyclic repetition, in one channel, so less redundancy; minimum image 256×256 | fixed 100 bits: 61 data bits (BCH_5, default), 40–75 by ECC mode |
| Extraction | blind, needs payload length | blind, needs payload length | blind |
| JPEG, noise, brightness, overlay/mask | yes | yes (README table: all pass) | yes |
| Resize | only after resizing back to the original dimensions | **fails** at 50% (all methods); no recovery helpers | yes, resolution-independent |
| Crop | only with known crop parameters, or by estimating them using the original | **fails** for `dwtDct`/`dwtDctSvd`; `rivaGan` passes | ~20% area loss |
| Rotation | only after rotating back by the known angle | **fails** at 30° (all methods) | not claimed |
| Reliability notes | - | README: "cannot guarantee" exact decoding even unattacked; weak on flat backgrounds | - |
| Key | the "password" is a NumPy `RandomState` seed, not cryptographic | none | none |
| Speed (1080p, CPU) | - | `dwtDct` ~0.3 s embed / 0.2 s decode; `dwtDctSvd` ~2 s / 1 s | ~0.1 s on GPU |
| Dependencies | NumPy, OpenCV, PyWavelets | NumPy, OpenCV, PyWavelets (+ ONNX for `rivaGan`) | PyTorch and model downloads |

**Takeaways:**

- **Geometric robustness.** Both classical libraries need the original geometry back before extraction. `blind_watermark`'s headline robustness to rotation, resize, and crop comes from its demos *undoing the attack with known parameters*. `invisible-watermark` is honest that it fails. Either way, §9's geometry search is what supplies geometric robustness.
- **`invisible-watermark` as the alternative.** It has a similar design to `blind_watermark` but uses one channel instead of three, so it has less redundancy, and it ships no recovery helpers. Its `dwtDctSvd` mode is the designated fallback should `blind_watermark` prove unsuitable; `rivaGan`'s 32 bits are too few.
- **TrustMark pointer variant.** TrustMark can't carry $`\sigma`$ in its 61 bits. A variant could watermark a random 61-bit ID that indexes a public registry of sidecars. That trades an online registry, which sees lookups, for better robustness. It is not part of the POC.
- **Decision:** `blind_watermark`, with a self-contained payload. `invisible-watermark` (`dwtDctSvd`) is kept as the alternative, behind the same embed/extract interface so it can be swapped in.
- **Public payload.** The payload is readable by anyone in all three libraries. That is fine, because integrity comes from $`\sigma`$, not from the watermark.

## 12.3 Geometry search

Extraction is cheap compared with a wrong answer, and a false positive needs a valid RSA signature, so the verifier can afford to try many candidates: original size first, then standard resolutions at the image's aspect ratio, then rotations of ±1–5°. The POC should measure the cost per candidate and the success rate under common transformations (re-encoding, social-media resizing, screenshots).

# 13. Cost and scalability

## 13.1 Circuit size

Estimates assume SHA-256 compression at ≈ 22.6k AND gates (Bristol Fashion) and a $`k`$-bit modular multiplication at ≈ $`6k^2`$ AND gates (schoolbook multiplication plus Barrett reduction by a constant). XOR gates are free.

| | `dev` | `poc` | `full` |
|---|---|---|---|
| Lamport $`\mathsf{pk}`$ recomputation | 32 | 128 | 256 |
| Lamport leaf hash | 17 | 65 | 129 |
| Merkle paths + membership leaf | 7 | 27 | 37 |
| FDH | 1 | 2 | 8 |
| **SHA-256 compressions** | **57 ≈ 1.3M AND** | **222 ≈ 5.0M AND** | **430 ≈ 9.7M AND** |
| 3 modular multiplications | ≈ 0.3M | ≈ 4.7M | ≈ 75M |
| **Total AND gates** | **≈ 1.6M** | **≈ 10M** | **≈ 85M** |
| Garbled size (half-gates, 32 B/AND) | ≈ 50 MB | ≈ 320 MB | ≈ 2.7 GB |
| Bob input bits = OTs | ≈ 9k | ≈ 37k | ≈ 73k |

**Optional optimization:** replace in-circuit SHA-256 with an AES-based Davies-Meyer hash (AES-128 is ≈ 6.4k AND gates). That makes the hash part about 3.5× cheaper, at the cost of 128-bit outputs and non-standard hashing outside the circuit.

## 13.2 OT cost

Each Chou-Orlandi OT costs a few exponentiations. In a Schnorr group (2048-bit $`p`$, 256-bit $`q`$), with GMP-backed Haskell `Integer`, `poc` takes on the order of a minute. IKNP OT extension with the KOS check (§3.4; 128 base OTs plus symmetric crypto for the rest) is optional for the native CLI and required for the browser demo.

## 13.3 Merkle-tree scalability

**Charlie's key tree:**

- **Capacity:** $`2^{h_C}`$ signatures.
- **Keygen:** ≈ $`2^{h_C} \times (2n \text{ PRF} + 2n \text{ hash} + 65 \text{ blocks})`$. In `poc` that is ≈ 38M SHA-256 calls: seconds to tens of seconds natively. Each extra level doubles it.
- **Storage:** the seed plus the tree ($`2^{h_C+1}`$ × 16 B = 2 MB at $`h_C = 16`$), or less with Merkle traversal algorithms.
- **Circuit cost:** +1 compression and +128 OT bits per level. This is logarithmic in capacity, so tall trees are cheap.
- **Exhaustion:** Charlie generates a new tree and registers a new $`R_C`$. Multi-level "hypertrees" (XMSS^MT, SPHINCS+) avoid big key generation, but each level adds another *full Lamport verification* to the circuit (~200 compressions), so they are a poor fit here.
- **Reuse:** Charlie must never reuse a leaf. Two signatures from one leaf reveal both halves at the differing bit positions, which enables forgeries. Alice cannot detect reuse, because she never sees the leaf.

**Membership tree:**

- **Height:** $`h_T = \lceil\log_2(\#\text{witnesses})\rceil`$; 10 levels for 1 024 witness slots costs ≈ 0.23M AND gates.
- **Updates:** $`O(h_T)`$ hashes per change, but every witness's path changes. Publishing the whole (pseudorandom) tree makes redistribution trivial.
- **Privacy:** the anonymity set is the number of real leaves.

# 14. Related work

| Work | What it shares | Differences from this scheme |
|---|---|---|
| **Privacy Pass / Private Access Tokens** (RFC 9576 architecture, RFC 9578 issuance; Blind RSA, RFC 9474) | **Closest deployed architecture:** a separate *Attester* (≈ Charlie) and *Issuer* (≈ Alice), publicly verifiable Blind-RSA tokens, unlinkable issuance | Tokens sign a random nonce, not attested content. The issuer *trusts the attester's word* rather than checking a proof bound to the blinded message. The issuer knows which attester vouched. |
| **Issuer-hiding anonymous credentials** (Bobolz et al., CANS 2021), Idemix / U-Prove | **Closest cryptographic functionality:** prove you hold a credential from *some* issuer in a hidden set, without revealing which one | Built on pairing-based signatures (BBS / Pointcheval-Sanders) with efficient algebraic ZK, not garbled circuits. Show-proofs rather than re-issuing a fresh blind signature. No image binding. |
| **Fischlin (CRYPTO 2006):** blind signatures via commit + sign + NIZK | Same recipe: the user proves the blinded value is well-formed | Generic; no witness or predicate on the message |
| **Juels-Luby-Ostrovsky (CRYPTO 1997):** blind signatures from generic 2PC | Exactly draft v1 (signing key inside the 2PC) | Theoretical feasibility, not efficiency |
| **JKO (CCS 2013):** ZK from garbled circuits | The proof technique in §7 | None; it is a building block |
| **DAA / Intel EPID** | Anonymous attestation by one of many trusted devices | Group-signature based; the issuer holds a membership credential; no blind re-signing |
| **PhotoProof** (S&P 2016), **ZK-IMG** (2022), **VerITAS** (Datta-Chen-Boneh 2024) | Privacy-preserving image provenance with ZK | They prove an image is a *permitted edit* of a camera-signed original (SNARKs), and the camera key is public. They are robust to edits *cryptographically*, at much higher cost, with no blind issuer. |
| **C2PA soft bindings / Durable Content Credentials**, TrustMark | Watermark plus fingerprint to recover provenance after metadata stripping | The watermark is a lookup pointer to a manifest; no blindness or witness anonymity |

**Summary:** this scheme is a Privacy Pass-style attester/issuer split in which the issuer *cryptographically* verifies an issuer-hiding credential bound to the blinded message. It is instantiated with Lamport+Merkle (the credential), JKO garbled circuits (the proof), and Chaum RSA-FDH (the blind signature), plus image-specific binding.

# 15. Open questions

- Calibrate $`\tau`$: measure the pHash shift caused by watermark embedding, plus typical transformations, against the false-match rate between unrelated images.
- Choose the geometry-search candidate list and its cost budget.
- Measure `blind_watermark`'s extraction reliability on the 840-bit payload across image sizes. If it falls short, switch to the `invisible-watermark` alternative (§12.2).

> **Implementation note (results).** Measured with `python -m provimg calibrate` on 28 public-domain NASA photos, downscaled to at most 800 px (378 pairs of different photos). The full table is in the README ("Calibration results").
> - **$`\tau = 12`$.** Different photos were never closer than 14 (median 32). Embedding the watermark moves pHash by at most 2. Watermarked copies stayed within 4 after JPEG, downscaling, a screenshot (downscale plus JPEG), brightness and noise, and within 12 after a 2° rotation. A 5% crop moves pHash by 4–16, so about a third of cropped copies fall outside $`\tau`$.
> - **Geometry candidates:** the image as given; resizes to common long-side sizes (320–4096 px) between ½ and 4 times the current size, nearest first; then rotations back by ±1–5°. That is up to about 40 extractions. Extraction is vectorised (about 0.07 s at 640×480, 3 s at 4096×3072), so a full search costs seconds. Recovered downscales typically needed about 7 candidates and rotations about 23.
> - **Reliability of `blind_watermark`:** the 840-bit `poc` payload was recovered from 27/28 untouched copies, 26/28 after JPEG 90, 23/28 after JPEG 75, 0/28 after JPEG 50, 27/28 after downscaling, 10/28 after a screenshot, 26/28 after a 2° rotation and 0/28 after a 5% crop. The 456-bit `dev` payload is more robust (for example 22/28 after a screenshot). The one untouched failure is a small, mostly pure-white image: saturated pixels clip the embedded changes. The library is adequate for the POC; `invisible-watermark` was not evaluated.
