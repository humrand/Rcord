# rcord

Self-hosted encrypted chat. One binary: GUI client + server.

## Build (do this on YOUR machine for best compatibility)
    sudo apt install libasound2-dev pkg-config build-essential tor   # Debian/Devuan/Ubuntu (tor gets bundled in the AppImage)
    ./build-appimage.sh        # -> Rcord-x86_64.AppImage
The AppImage built on a newer distro needs a newer glibc; building on your own system avoids that.
Runtime needs libasound2 (for the notification ping) and FUSE 2, or run with --appimage-extract-and-run.

## Host a server on your PC
Works behind any router / CGNAT / hotspot (no port forwarding). **Tor is the default**, always:

    ./Rcord-x86_64.AppImage server --reg-code SOMETHING

The server is published as a Tor v3 onion service (free, open source, end-to-end encrypted; `tor` is bundled
in the AppImage) and prints its progress (0% -> 100%) and then the address `xxxx.onion:80#fingerprint`.
* The `.onion` address and the `#fingerprint` **never change** as long as you keep `rcord-data/tor-server/hs/`
  and `rcord-data/server.key` (back both up). The client has that address built in (`DEFAULT_SERVER` in
  `src/client.rs`), so friends only type username + password (and the registration code the first time).
  If you ever lose those keys the address changes: put the new one in `DEFAULT_SERVER` and rebuild, or have
  people paste it under "Advanced" on the login screen.
* Layers: Tor's onion encryption, rcord's quantum-resistant Noise session on top (ML-KEM-1024 + X25519, see
  "Security model"), and the pinned fingerprint. Nobody in the
  middle sees messages, and Tor hides the server's and the clients' IPs.
* On the login screen the client shows "Connecting to Tor, please wait..." with a live 0-100% bar while its
  private Tor starts (~30 s the first time, faster afterwards). Data in `rcord-data/tor-client/`.
  Use your own Tor with `RCORD_SOCKS=127.0.0.1:9050` (or `RCORD_TOR_SYSTEM=1` to fall back to a Tor already running on
  127.0.0.1:9050/9150 if the private one cannot start; it is no longer tried silently); `RCORD_TOR_TIMEOUT=300` gives more time on slow networks;
  `RCORD_TOR=/path/to/tor` picks another tor binary.
* Hardening of the Tor side: in Tor mode the server listens on 127.0.0.1 only (nobody can reach it outside Tor, and
  the LAN/IPv6 addresses are not printed); tor runs with `NoExec` (unless bridges need obfs4proxy), `SafeSocks`, the client
  SOCKS port accepts only 127.0.0.1, the onion service enables intro-point DoS defense and (tor >= 0.4.8) proof-of-work,
  and the `tor-*` directories are forced to mode 700.
* Options: `--no-tunnel` uses no tunnel (LAN/IPv6 + UPnP only: your IP is then visible to whoever connects).
  `--bore` (and `--tunnel-server/-port/-secret`) is **disabled** unless you start with `RCORD_ALLOW_BORE=1`: a bore
  relay sees the IP of the server and of every client and when they connect; Tor does not.
* Hide that you use Tor at all (from your ISP / network): use bridges, e.g.
  `sudo apt install obfs4proxy`, then
  `RCORD_TOR_PT="obfs4 exec /usr/bin/obfs4proxy" RCORD_TOR_BRIDGES="obfs4 1.2.3.4:443 FINGERPRINT cert=... iat-mode=0" ./Rcord-x86_64.AppImage`
  (several bridges separated by `;`; get bridges at https://bridges.torproject.org). Works for client and server.

Other options:

    ./Rcord-x86_64.AppImage server --port 8080 --reg-code SOMETHING

Prints LAN/IPv6 addresses and tries UPnP to open the port on your router. If that fails, forward TCP 8080
yourself, or use --tunnel.

## Voice calls
* **DM calls**: open a DM and press *Call*. The other person gets an incoming-call window and a ringtone
  (bell chime); you hear a *different* tone (425 Hz "calling" tone) until they answer. They can Accept or Decline.
* **Voice channels**: the server owner ticks *Voice channel* in "+ channel". They show as `(v) name` with the
  people inside listed below; click to join, *Hang up* to leave (up to 8 people).
* **Mute** button in the call bar (everyone sees "(muted)"). Use headphones: there is no echo cancellation.
* **Alone for 3 minutes** (nobody answered, or everybody left): the call ends and a notice says so.
* **Encryption**: end-to-end, also in voice channels. Each participant makes a random key per call and sends it
  to every other participant sealed with the pairwise DM key (X25519 + ChaCha20-Poly1305); audio frames are
  sealed with it. The server, Tor and bore only relay ciphertext. Audio goes through the same Tor onion
  connection as everything else (Tor is TCP only, so no UDP is used). Like DMs: no forward secrecy, and a
  malicious server could replay old audio of an earlier call.
* **Quality**: 16 kHz IMA ADPCM, about 13 KB/s per speaker; silence is not sent (so it is visible *when* you
  speak, not what). The playback buffer grows by itself on jittery Tor circuits. `RCORD_VAD=0.02` raises the
  microphone threshold if background noise keeps opening your mic.

## Data
Everything lives in `rcord-data/` next to the AppImage: server.db, server.key (keep it secret and backed up),
client.json, known_servers.json, known_keys.json. Nothing is written to hidden folders.

## Security model
* **Quantum-resistant everywhere (hybrid X25519 + ML-KEM-1024, like Mullvad's PQ tunnels).**
  * *Tunnels* (Tor, bore, LAN): every connection first runs an ephemeral ML-KEM-1024 (FIPS 203) exchange whose secret
    is mixed into the Noise handshake as a pre-shared key (`Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`). No fallback to a
    non-PQ handshake. Tor's own circuit crypto is not post-quantum; this layer on top is what protects the content.
  * *DMs, calls and servers*: your identity is X25519 plus an ML-KEM-1024 key, both derived from your password (same
    password -> same keys on any device). The key between two people is
    `HKDF(X25519(a,B) || ML-KEM secret that A encapsulates to B, both identities, ciphertext)`, directional, and the
    1568-byte ML-KEM ciphertext travels inside every sealed blob (format v3; sealed messages are ~2 KB bigger).
    Call keys and server group keys are random 32-byte symmetric keys that only travel sealed under that key, and
    voice frames / server messages use symmetric ciphers (256-bit keys), so they are covered too.
  * An attacker has to break X25519 AND ML-KEM-1024: recorded traffic cannot be read later with a quantum computer.
  * **No downgrade**: you never send anything to a friend whose public key lacks the ML-KEM part (they must update and
    log in once); a post-quantum key replaced by a 32-byte one shows up as "key changed". Old accounts are upgraded
    automatically at their first login (same X25519 key, ML-KEM key added); old messages (formats v1/v2) stay readable.
  * **Everybody must update**: servers and clients of older versions cannot talk to this one.
  * Limits: authentication is still X25519 + pinned keys (stops live attackers today, not a future quantum
    impersonation); there is still no forward secrecy (static password-derived keys), and the public keys can be
    attacked offline by guessing the password (Argon2id makes that slow, so use a long password); messages written
    before the upgrade keep their old X25519-only protection.
* **Metadata (what relays and anybody on the path can see).** Tor hides who talks to the server (the relays never see
  the destination of an onion service) and the bore relay is off by default. On top of that rcord shapes its traffic:
  every record on the wire has the same size (528 bytes), a record leaves at every tick (real or dummy, the receiver
  drops dummies) and the rate only moves between coarse levels: idle ~1 KB/s, active ~10 KB/s, call ~26 KB/s constant
  (silence and speech look the same), bulk (images, history) up to ~100 KB/s. After activity the rate stays up for a
  random 1-3 s, so exact message counts, lengths and pauses are blurred. Cost: about 90 MB/day of cover traffic per
  direction while the app is open and idle, and a chat message takes about a second to leave. `RCORD_SHAPE=off`
  turns the shaping off (no dummies, no delay).
  **What stays visible**, because no software can hide it: that you are connected to Tor and for how long, your
  rough traffic volume over hours, the start of a big transfer (images, history) as a burst, and anybody who watches
  both ends of the connection can still correlate them by timing (a limit of Tor itself). The first Tor relay (or
  bridge) sees your IP. The rcord SERVER itself still learns who writes to whom and when (it routes the messages);
  it never sees the content.
* Transport: Noise XXpsk0 (X25519 + ML-KEM-1024 PSK, ChaCha20-Poly1305), server key pinned on first use.
* Server channels are end-to-end encrypted too: the owner's client creates a group key, members hand it to newcomers sealed with their pairwise key, and the server only accepts ciphertext.
* Voice frames use the same two stacked ciphers.
* DM text, images and voice keys use two stacked ciphers with independent subkeys (XChaCha20-Poly1305 inside
  AES-256-GCM, format v2); old single-layer messages still open.
* DMs: end-to-end. The password never leaves your PC; Argon2id splits it into a login key (sent) and
  an identity secret (never sent). The server stores only ciphertext. Compare the safety number
  with your friend to rule out a swapped key. No forward secrecy (static keys).
* Guild channels are encrypted in transit but the server can read them.
