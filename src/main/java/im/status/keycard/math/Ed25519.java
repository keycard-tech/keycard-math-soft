package im.status.keycard.math;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;

/**
 * ed25519 signatures from the card's own module. Reported unsupported: the module belongs to the
 * platform, and what this build has instead is a modular arithmetic engine with no ed25519 in it. Callers catch this and
 * do the Edwards arithmetic themselves, which is slower but needs nothing the software build lacks.
 *
 * Every method here would take RFC 8032 order: seed in, signature out, public key in.
 */
public class Ed25519 {

  /** @throws ISOException always, with SW_FUNC_NOT_SUPPORTED. */
  public Ed25519(byte keyMemoryType) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }

  /** The seed to sign with, which the real implementation stores verbatim and expands per RFC 8032. */
  public void setSeed(byte[] seed, short seedOff) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }

  /** The pure Ed25519 signature of a message, 64 bytes, RFC 8032 order. */
  public short sign(byte[] message, short messageOff, short messageLen, byte[] out, short outOff) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    return 0;
  }

  /** The public key to verify against. Nothing derives it from the seed. */
  public void setPublicKey(byte[] point, short pointOff) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }

  /** Whether a signature is the one the public key accepts for the message. */
  public boolean verify(byte[] message, short messageOff, short messageLen,
      byte[] signature, short signatureOff) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    return false;
  }

  /** Wipes both keys, which is the only way to reach a seed the module is holding. */
  public void clear() {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }
}
