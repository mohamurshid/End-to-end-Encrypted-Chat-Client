'use strict'

const {
  bufferToString,
  genRandomSalt,
  generateEG,
  computeDH,
  verifyWithECDSA,
  HMACtoAESKey,
  HMACtoHMACKey,
  HKDF,
  encryptWithGCM,
  decryptWithGCM,
  cryptoKeyToJSON,
  govEncryptionDataStr
} = require('./lib')

class MessengerClient {
  constructor (certAuthorityPublicKey, govPublicKey) {
    this.caPublicKey = certAuthorityPublicKey
    this.govPublicKey = govPublicKey
    this.username = null
    this.EGKeyPair = null
    this.certs = {}
    this.conns = {}
  }

  async generateCertificate (username) {
    this.username = username
    this.EGKeyPair = await generateEG()
    return { username, publicKey: this.EGKeyPair.pub }
  }

  async receiveCertificate (certificate, signature) {
    const certString = JSON.stringify(certificate)
    const ok = await verifyWithECDSA(this.caPublicKey, certString, signature)
    if (!ok) throw new Error('Invalid certificate signature')
    this.certs[certificate.username] = certificate
  }

  async _initConn (peerName, isSender) {
    const peerCert = this.certs[peerName]
    if (!peerCert) throw new Error(`No certificate for ${peerName}`)

    const dhInit = await computeDH(this.EGKeyPair.sec, peerCert.publicKey)
    const [rootKey, chainKey] = await HKDF(dhInit, dhInit, 'init')
    const dhKeyPair = await generateEG()
    const theirRatchetPubJson = JSON.stringify(await cryptoKeyToJSON(peerCert.publicKey))

    this.conns[peerName] = {
      rootKey,
      sendChainKey: isSender ? chainKey : null,
      recvChainKey: isSender ? null : chainKey,
      dhKeyPair,
      theirRatchetPubSerialized: theirRatchetPubJson,
      seenCiphertexts: new Set(),
      skippedMsgKeys: new Map(),
      recvCount: 0, // track message index
      sendCount: 0
    }
  }

  _ctToHex (ct) {
    return Buffer.from(ct).toString('hex')
  }

  async sendMessage (name, plaintext) {
    if (!this.EGKeyPair || !this.username) throw new Error('Generate your certificate first')
    if (!this.certs[name]) throw new Error(`No certificate for ${name}`)

    if (!this.conns[name]) await this._initConn(name, true)
    const conn = this.conns[name]

    if (!conn.sendChainKey && conn.recvChainKey) conn.sendChainKey = conn.recvChainKey
    if (!conn.sendChainKey) conn.sendChainKey = await HMACtoHMACKey(conn.rootKey, 'init-chain')

    conn.sendCount += 1
    conn.sendChainKey = await HMACtoHMACKey(conn.sendChainKey, 'chain-step')
    const msgKeyCrypto = await HMACtoAESKey(conn.sendChainKey, 'msg-key', false)
    const msgKeyRaw = await HMACtoAESKey(conn.sendChainKey, 'msg-key', true)

    const govEphemeral = await generateEG()
    const dhGov = await computeDH(govEphemeral.sec, this.govPublicKey)
    const govAESKey = await HMACtoAESKey(dhGov, govEncryptionDataStr, false)
    const ivGov = genRandomSalt()
    const cGov = await encryptWithGCM(govAESKey, msgKeyRaw, ivGov)

    const header = {
      ratchetPub: this.EGKeyPair.pub,
      vGov: govEphemeral.pub,
      cGov,
      ivGov,
      receiverIV: genRandomSalt(),
      senderUsername: this.username,
      recipientUsername: name,
      counter: conn.sendCount // mark message order
    }

    const aad = JSON.stringify(header)
    const ciphertext = await encryptWithGCM(msgKeyCrypto, plaintext, header.receiverIV, aad)
    return [header, ciphertext]
  }

  async receiveMessage (name, [header, ciphertext]) {
    if (!this.EGKeyPair || !this.username) throw new Error('Generate your certificate first')
    if (!this.certs[name]) throw new Error(`No certificate for ${name}`)

    if (header && header.recipientUsername !== undefined && header.recipientUsername !== this.username) {
      throw new Error('Message not intended for this recipient')
    }

    if (!this.conns[name]) await this._initConn(name, false)
    const conn = this.conns[name]

    const ctHex = this._ctToHex(ciphertext)
    if (conn.seenCiphertexts.has(ctHex)) throw new Error('Replay attack detected')
    conn.seenCiphertexts.add(ctHex)

    if (!header || !header.ratchetPub) throw new Error('Missing ratchet public key in header')

    const headerRatchetJson = JSON.stringify(await cryptoKeyToJSON(header.ratchetPub))
    if (headerRatchetJson !== conn.theirRatchetPubSerialized) {
      const dhOut = await computeDH(conn.dhKeyPair.sec, header.ratchetPub)
      const [newRoot, newRecvChain] = await HKDF(conn.rootKey, dhOut, 'ratchet')
      conn.rootKey = newRoot
      conn.recvChainKey = newRecvChain
      conn.theirRatchetPubSerialized = headerRatchetJson
      conn.recvCount = 0
    } else if (!conn.recvChainKey) {
      conn.recvChainKey = conn.sendChainKey || await HMACtoHMACKey(conn.rootKey, 'init-chain')
    }

    // Handle out-of-order: use header.counter to derive correct key
    const counter = header.counter || ++conn.recvCount
    const recvMsgKey = await this._deriveMessageKey(conn, counter)

    const aad = JSON.stringify(header)
    const plaintextBuf = await decryptWithGCM(recvMsgKey, ciphertext, header.receiverIV, aad)
    return bufferToString(plaintextBuf)
  }

  async _deriveMessageKey (conn, counter) {
    if (conn.skippedMsgKeys.has(counter)) {
      const key = conn.skippedMsgKeys.get(counter)
      conn.skippedMsgKeys.delete(counter)
      return key
    }

    // derive forward until we reach desired counter
    while (conn.recvCount < counter) {
      conn.recvCount += 1
      conn.recvChainKey = await HMACtoHMACKey(conn.recvChainKey, 'chain-step')
      const msgKey = await HMACtoAESKey(conn.recvChainKey, 'msg-key', false)
      conn.skippedMsgKeys.set(conn.recvCount, msgKey)
    }
    return conn.skippedMsgKeys.get(counter)
  }
}

module.exports = { MessengerClient }
