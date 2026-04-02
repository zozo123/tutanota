import { AesKey, FIXED_IV, generateIV, IV_BYTE_LENGTH, keyToUint8Array, uint8ArrayToKey } from "./SymmetricCipherUtils.js"
import { AES_CBC_FACADE, AesCbcFacade } from "./AesCbcFacade.js"
import { getSymmetricCipherVersion, SymmetricCipherVersion } from "./SymmetricCipherVersion.js"
import { assert, assertNotNull, isKeyVersion, KeyVersion } from "@tutao/tutanota-utils"
import { AesKeyLength, getAndVerifyAesKeyLength } from "./AesKeyLength.js"
import { random } from "../../random/Randomizer.js"
import { AeadFacade } from "./AeadFacade"
import { SymmetricKeyDeriver, SymmetricSubKeys } from "./SymmetricKeyDeriver"
import { AEAD_ATTRIBUTE_ON_UNAUTHENTICATED_INSTANCE_DOMAIN } from "../../misc/Constants"
import { CryptoError } from "../../misc/CryptoError"

/**
 * KeyVersion implies SymmetricCipherVersion.Aead
 */
type InstanceKeyCacheKeyVersion = SymmetricCipherVersion.UnusedReservedUnauthenticated | SymmetricCipherVersion.AesCbcThenHmac | KeyVersion
interface InstanceKeyCache {
	set: (version: InstanceKeyCacheKeyVersion, value: SymmetricSubKeys) => void
	get: (version: InstanceKeyCacheKeyVersion) => SymmetricSubKeys | undefined
}

/**
 * Decrypts one attribute of one given instance.
 */
export interface ValueDecryptor {
	readonly inputKeyInfo: "none" | "sessionKey" | KeyVersion
	getValue(key: AesKey): Uint8Array
}

class AecCbcDecryptor implements ValueDecryptor {
	readonly inputKeyInfo: "sessionKey" | KeyVersion = "sessionKey"
	constructor(
		private readonly ciphertext: Uint8Array,
		private readonly aesCbcFacade: AesCbcFacade,
		private readonly cipherVersion: SymmetricCipherVersion,
	) {}
	getValue(key: AesKey): Uint8Array {
		// let subKeys = cache.get(SymmetricCipherVersion.AesCbcThenHmac)
		// if (!subKeys) {
		// 	subKeys = this.symmetricKeyDeriver.deriveSubKeys(key, cipherVersion)
		// }
		return this.aesCbcFacade.decrypt(key, this.ciphertext, true, true, this.cipherVersion, false)
	}
}

class AeadWithGroupKeyDecryptor implements ValueDecryptor {
	constructor(
		private readonly ciphertext: Uint8Array,
		private readonly aeadFacade: AeadFacade,
		readonly inputKeyInfo: "sessionKey" | KeyVersion,
		private readonly kdfNonce: Uint8Array,
		private readonly globalInstanceTypeId: string,
		private readonly symmetricKeyDeriver: SymmetricKeyDeriver,
		private readonly associatedData: Uint8Array,
		private readonly cache: InstanceKeyCache,
	) {}
	getValue(key: AesKey): Uint8Array {
		let subKeys = this.cache.get(SymmetricCipherVersion.AesCbcThenHmac)
		if (!subKeys) {
			subKeys = this.symmetricKeyDeriver.deriveSubKeysAeadFromGroupKey(key, this.kdfNonce, this.globalInstanceTypeId)
		}
		return this.aeadFacade.decrypt(subKeys, this.ciphertext, this.associatedData)
	}
}

class AeadWithSessionKeyDecryptor implements ValueDecryptor {
	readonly inputKeyInfo: "sessionKey" | KeyVersion = "sessionKey"
	constructor(
		private readonly ciphertext: Uint8Array,
		private readonly aeadFacade: AeadFacade,
		private readonly kdfNonce: Uint8Array,
		private readonly globalInstanceTypeId: string,
		private readonly symmetricKeyDeriver: SymmetricKeyDeriver,
		private readonly associatedData: Uint8Array,
		private readonly cache: InstanceKeyCache,
	) {}
	getValue(key: AesKey): Uint8Array {
		let subKeys = this.cache.get(SymmetricCipherVersion.AesCbcThenHmac)
		if (!subKeys) {
			subKeys = this.symmetricKeyDeriver.deriveSubKeysAeadFromGroupKey(key, this.kdfNonce, this.globalInstanceTypeId)
		}
		return this.aeadFacade.decrypt(subKeys, this.ciphertext, this.associatedData)
	}
}

class InstanceDecryptor {
	private readonly cache: InstanceKeyCache = new Map()
	private readonly utf8TextEncoder = new TextEncoder()

	constructor(
		private readonly nullableKdfNonce: Uint8Array | null,
		private readonly globalInstanceTypeId: string,
		private readonly aesCbcFacade: AesCbcFacade,
		private readonly aeadFacade: AeadFacade,
		private readonly symmetricKeyDeriver: SymmetricKeyDeriver,
	) {}

	getValueDecryptor(ciphertext: Uint8Array, fieldPath: string): ValueDecryptor {
		const cipherVersion = getSymmetricCipherVersion(ciphertext)
		switch (cipherVersion) {
			case SymmetricCipherVersion.UnusedReservedUnauthenticated:
			case SymmetricCipherVersion.AesCbcThenHmac:
				return new AecCbcDecryptor(ciphertext, this.aesCbcFacade, cipherVersion)
			case SymmetricCipherVersion.AeadWithGroupKey: {
				const kdfNonce = assertNotNull(this.nullableKdfNonce) // TODO handle error?
				const keyVersion = this.getGroupKeyVersion(ciphertext)
				const associatedData = this.utf8TextEncoder.encode(AEAD_ATTRIBUTE_ON_UNAUTHENTICATED_INSTANCE_DOMAIN + fieldPath)
				return new AeadWithGroupKeyDecryptor(
					ciphertext,
					this.aeadFacade,
					keyVersion,
					kdfNonce,
					this.globalInstanceTypeId,
					this.symmetricKeyDeriver,
					associatedData,
					this.cache,
				)
			}
			case SymmetricCipherVersion.AeadWithSessionKey: {
				const kdfNonce = assertNotNull(this.nullableKdfNonce) // TODO handle error?
				const associatedData = this.utf8TextEncoder.encode(AEAD_ATTRIBUTE_ON_UNAUTHENTICATED_INSTANCE_DOMAIN + fieldPath)
				return new AeadWithSessionKeyDecryptor(
					ciphertext,
					this.aeadFacade,
					kdfNonce,
					this.globalInstanceTypeId,
					this.symmetricKeyDeriver,
					associatedData,
					this.cache,
				)
			}
		}
	}

	private getGroupKeyVersion(ciphertext: Uint8Array): KeyVersion {
		const keyVersionLengthByte = ciphertext[1]
		if (keyVersionLengthByte !== 0) {
			throw new CryptoError("Currently only one byte is supported for group key versions")
		}
		const groupKeyVersion = ciphertext[2]
		if (isKeyVersion(groupKeyVersion)) {
			return groupKeyVersion
		} else {
			throw new CryptoError("Unsupported group key version number")
		}
	}
}

/**
 * This facade contains all methods for encryption/ decryption for symmetric encryption incl. AES-128 and AES-256 in CBC mode or AEAD.
 *
 * Depending on the symmetric cipher version it adds an HMAC tag (Encrypt-then-Mac), in which case two different keys for encryption and authentication are
 * derived from the provided secret key.
 *
 * In case of AEAD, there is additional associated data. Needed both for encryption and decryption, but it is not part of the created ciphertext.
 */
export class SymmetricCipherFacade {
	/** whether we can use SubtleCrypto for big chunks of data (we use JS impl for most encryption) */
	private readonly subtleCryptoAvailable: boolean
	constructor(private readonly aesCbcFacade: AesCbcFacade) {
		this.subtleCryptoAvailable = crypto.subtle != null
		if (!this.subtleCryptoAvailable) {
			console.log("SubtleCrypto is not available, falling back to JS AES impl of decryption")
		}
	}

	/**
	 * Encrypts a byte array with AES in CBC mode.
	 *
	 * @param key   The key to use for the encryption.
	 * @param bytes The data to encrypt.
	 * @return The encrypted bytes.
	 */
	encryptBytes(key: AesKey, bytes: Uint8Array): Uint8Array {
		return this.encrypt(key, bytes, true, SymmetricCipherVersion.AesCbcThenHmac)
	}

	/**
	 * Encrypts a byte array with AES in CBC mode.
	 *
	 * Forces encryption without authentication. Only use in backward compatibility tests.
	 *
	 * @deprecated
	 */
	encryptBytesDeprecatedUnauthenticated(key: AesKey, bytes: Uint8Array): Uint8Array {
		return this.encrypt(key, bytes, true, SymmetricCipherVersion.UnusedReservedUnauthenticated, true, true)
	}

	/**
	 * Encrypts a byte array with AES in CBC mode with a custom IV.
	 *
	 * @deprecated use encryptBytes instead
	 */
	encryptBytesDeprecatedCustomIv(key: AesKey, bytes: Uint8Array, iv: Uint8Array): Uint8Array {
		return this.aesCbcFacade.encrypt(key, bytes, true, iv, true, SymmetricCipherVersion.AesCbcThenHmac)
	}

	/**
	 * Encrypts a byte array with AES in CBC mode with a custom IV.
	 *
	 * Forces encryption without authentication. The custom IV is prepended to the returned CBC ciphertext.
	 *
	 * @deprecated use encryptBytes instead.
	 */
	encryptBytesDeprecatedUnauthenticatedCustomIv(key: AesKey, bytes: Uint8Array, iv: Uint8Array): Uint8Array {
		return this.aesCbcFacade.encrypt(key, bytes, true, iv, true, SymmetricCipherVersion.UnusedReservedUnauthenticated, true)
	}

	/**
	 * Decrypts byte array with AES in CBC mode.
	 *
	 * @param key   The key to use for the decryption.
	 * @param bytes A byte array that was encrypted with the same key before.
	 * @return The decrypted bytes.
	 */
	public decryptBytes(key: AesKey, bytes: Uint8Array): Uint8Array {
		return this.decrypt(key, bytes, true, true, false)
	}

	public async asyncDecryptBytes(key: AesKey, bytes: Uint8Array): Promise<Uint8Array> {
		if (this.subtleCryptoAvailable) {
			return this.decryptAsync(key, bytes)
		} else {
			return this.decrypt(key, bytes, true, true, false)
		}
	}

	/**
	 * Decrypts byte array without enforcing authentication.
	 *
	 * ONLY USE FOR LEGACY data!
	 *
	 * @deprecated
	 */
	public decryptBytesDeprecatedUnauthenticated(key: AesKey, bytes: Uint8Array): Uint8Array {
		return this.decrypt(key, bytes, true, true, true)
	}

	/**
	 * Decrypts a key without enforcing authentication.
	 * Must include an iv in the ciphertext.
	 *
	 * ONLY USE FOR LEGACY data!
	 *
	 * @deprecated
	 */
	public decryptKeyDeprecatedUnauthenticated(key: AesKey, bytes: Uint8Array): AesKey {
		return uint8ArrayToKey(this.decrypt(key, bytes, false, true, true))
	}

	/**
	 * Decrypts a key without enforcing authentication.
	 * The fixed IV will be used and must not be included in the ciphertext.
	 *
	 * ONLY USE FOR LEGACY data!
	 *
	 * @deprecated
	 */
	public decryptKeyDeprecatedUnauthenticatedFixedIv(key: AesKey, bytes: Uint8Array): AesKey {
		return uint8ArrayToKey(this.decrypt(key, bytes, false, false, true))
	}

	/**
	 * Encrypts a hex coded key with AES in CBC mode.
	 *
	 * @param key          The key to use for the encryption.
	 * @param keyToEncrypt The key that shall be encrypted.
	 * @return The encrypted key.
	 */
	encryptKey(key: AesKey, keyToEncrypt: AesKey): Uint8Array {
		switch (getAndVerifyAesKeyLength(key)) {
			case AesKeyLength.Aes128:
				// we never authenticate keys encrypted with a legacy AES-128 key, because we rotate all keys to 256 to ensure authentication
				return this.encrypt(key, keyToUint8Array(keyToEncrypt), false, SymmetricCipherVersion.UnusedReservedUnauthenticated, false)
			case AesKeyLength.Aes256:
				return this.encrypt(key, keyToUint8Array(keyToEncrypt), false, SymmetricCipherVersion.AesCbcThenHmac)
		}
	}

	/**
	 * Decrypts a key with AES in CBC mode.
	 *
	 * @param key   The key to use for the decryption.
	 * @param bytes The key that shall be decrypted.
	 * @return The decrypted key.
	 */
	public decryptKey(key: AesKey, bytes: Uint8Array): AesKey {
		switch (getAndVerifyAesKeyLength(key)) {
			case AesKeyLength.Aes128:
				return uint8ArrayToKey(this.decrypt(key, bytes, false, false, false))
			case AesKeyLength.Aes256:
				return uint8ArrayToKey(this.decrypt(key, bytes, false, true, false))
		}
	}

	private encrypt(
		key: AesKey,
		plainText: Uint8Array,
		padding: boolean,
		cipherVersion: SymmetricCipherVersion,
		mustGenerateRandomIv: boolean = true,
		skipAuthenticationEnforcement: boolean = false,
	): Uint8Array {
		const iv = mustGenerateRandomIv ? generateIV() : FIXED_IV
		switch (cipherVersion) {
			case SymmetricCipherVersion.UnusedReservedUnauthenticated:
			case SymmetricCipherVersion.AesCbcThenHmac:
				return this.aesCbcFacade.encrypt(key, plainText, mustGenerateRandomIv, iv, padding, cipherVersion, skipAuthenticationEnforcement)
			case SymmetricCipherVersion.AeadWithGroupKey:
			case SymmetricCipherVersion.AeadWithSessionKey:
				assert(mustGenerateRandomIv, "AEAD requires random IV")
				// we can only use this once all clients support it
				throw new Error("Not enabled")
		}
	}

	private decrypt(
		key: AesKey,
		cipherText: Uint8Array,
		padding: boolean,
		hasPrependedIv: boolean = true,
		skipAuthenticationEnforcement: boolean = false,
	): Uint8Array {
		const cipherVersion = getSymmetricCipherVersion(cipherText)
		switch (cipherVersion) {
			case SymmetricCipherVersion.UnusedReservedUnauthenticated:
			case SymmetricCipherVersion.AesCbcThenHmac: {
				return this.aesCbcFacade.decrypt(key, cipherText, hasPrependedIv, padding, cipherVersion, skipAuthenticationEnforcement)
			}
			case SymmetricCipherVersion.AeadWithGroupKey:
			case SymmetricCipherVersion.AeadWithSessionKey: {
				// use this as soon as we define what to use as associated data
				throw new Error("not yet enabled")
			}
		}
	}

	private decryptAsync(
		key: AesKey,
		cipherText: Uint8Array,
		hasPrependedIv: boolean = true,
		skipAuthenticationEnforcement: boolean = false,
	): Promise<Uint8Array> {
		const cipherVersion = getSymmetricCipherVersion(cipherText)
		switch (cipherVersion) {
			case SymmetricCipherVersion.UnusedReservedUnauthenticated:
			case SymmetricCipherVersion.AesCbcThenHmac: {
				return this.aesCbcFacade.decryptAsync(key, cipherText, hasPrependedIv, cipherVersion, skipAuthenticationEnforcement)
			}
			case SymmetricCipherVersion.AeadWithGroupKey:
			case SymmetricCipherVersion.AeadWithSessionKey: {
				// use this as soon as we define what to use as associated data
				throw new Error("not yet enabled")
			}
		}
	}

	private generateIV(): Uint8Array {
		return random.generateRandomData(IV_BYTE_LENGTH)
	}
}
export const SYMMETRIC_CIPHER_FACADE = new SymmetricCipherFacade(AES_CBC_FACADE)
