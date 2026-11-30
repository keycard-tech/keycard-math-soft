# Software BigNumberMath Library Package
This is a JavaCard library package that provides a fallback implementation of big number modular arithmetic operations.

## Package AID
`0xA0:0x00:0x00:0x08:0x04:0x00:0x02`

## Package Name

`im.status.keycard.math`

## Version

`1.2`

## Classes

```java
class BigNumberMath {
  void modAdd(byte[] a, short aOff, short aLen, byte[] b, short bOff, short bLen, byte[] n, short nOff, short nLen);
  void modMul(byte[] a, short aOff, short aLen, byte[] b, short bOff, short bLen, byte[] n, short nOff, short nLen);
  void modSub(byte[] a, short aOff, short aLen, byte[] b, short bOff, short bLen, byte[] n, short nOff, short nLen);
  void modRed(byte[] a, short aOff, short aLen, byte[] n, short nOff, short nLen);
}

class CurveMath {          // SW_FUNC_NOT_SUPPORTED
  CurveMath(byte[] params, short paramsOff, short fieldBits, short cofactor);
  void pointMultiply(byte[] point, short pointOff, byte[] scalar, short scalarOff, byte[] out, short outOff);
}

class Ed25519 {            // SW_FUNC_NOT_SUPPORTED
  Ed25519(byte keyMemoryType);
  void setSeed(byte[] seed, short seedOff);
  short sign(byte[] message, short messageOff, short messageLen, byte[] out, short outOff);
  void setPublicKey(byte[] point, short pointOff);
  boolean verify(byte[] message, short messageOff, short messageLen, byte[] signature, short signatureOff);
  void clear();
}

class X25519 {             // SW_FUNC_NOT_SUPPORTED
  X25519(byte keyMemoryType);
  void setPrivate(byte[] scalar, short scalarOff);
  short sharedSecret(byte[] peerPublic, short peerOff, byte[] out, short outOff);
  short getPublic(byte[] out, short outOff);
  void clear();
}
```

`BigNumberMath` is implemented; the other three throw, which is what makes an applet that links
against this package installable and able to report the feature as absent. The `.exp` is
byte-identical to the JCOP build's.

Built with `./gradlew build`.
