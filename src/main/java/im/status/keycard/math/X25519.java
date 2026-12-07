package im.status.keycard.math;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;

/**
 * Curve25519 Diffie-Hellman, RFC 7748. Reported unsupported: the module that does it belongs to the
 * platform, and what this build has instead is a modular arithmetic engine with no curve25519 in it.
 *
 * Unlike ed25519 there is nothing in this package to fall back to — a Montgomery ladder over
 * {@link BigNumberMath} would be a few dozen lines and has no caller yet, so it is not written here.
 * A caller that needs X25519 on a card running this build either ships the ladder or declines the
 * feature, and the capability has to be probed rather than assumed.
 *
 * Every method here would take RFC 7748 order: scalar in, peer u in, shared secret out.
 */
public class X25519 {

  /** @throws ISOException always, with SW_FUNC_NOT_SUPPORTED. */
  public X25519(byte keyMemoryType) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }

  /** The local scalar, which the real implementation clamps inside the module. */
  public void setPrivate(byte[] scalar, short scalarOff) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }

  /** The shared secret with a peer public value, 32 bytes. */
  public short sharedSecret(byte[] peerPublic, short peerOff, byte[] out, short outOff) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    return 0;
  }

  /** The public value belonging to the scalar last set, one multiplication away. */
  public short getPublic(byte[] out, short outOff) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    return 0;
  }

  /** Wipes both keys, which is the only way to reach a scalar the module is holding. */
  public void clear() {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }
}
