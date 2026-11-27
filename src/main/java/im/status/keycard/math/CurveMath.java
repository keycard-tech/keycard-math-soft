package im.status.keycard.math;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;

/**
 * Point arithmetic on a short Weierstrass curve chosen by the caller. Reported unsupported: the
 * operation is the EC engine's, and the squaring trick this package uses for modular multiplication
 * does not extend to points. Callers catch this and do the arithmetic themselves.
 */
public class CurveMath {

  /** @see #pointMultiply */
  public CurveMath(byte[] params, short paramsOff, short fieldBits, short cofactor) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }

  /**
   * Would write scalar * point into out, both as ANSI X9.62 uncompressed (04 || x || y) with
   * big-endian coordinates, the scalar big-endian.
   */
  public void pointMultiply(byte[] point, short pointOff, byte[] scalar, short scalarOff,
      byte[] out, short outOff) {
    ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
  }
}
