#ifndef HELPERS_H
#define HELPERS_H

#include "stdafx.h"

void HandleError (Napi::Env env, const char *message);
void HandleArgumentError (Napi::Env env, const char *message);

std::string StringAcpToUtf8(std::string inString);
std::string StringUtf8ToAcp(std::string inString);
double FileTimeToUnixTimeMs(FILETIME& ft);

// Возвращает буфер длиной dwLength (копирует данные, если фактический размер оказался меньше выделенного)
Napi::Buffer<uint8_t> TrimBuffer(Napi::Env env, Napi::Buffer<uint8_t> nbBuffer, DWORD dwLength);

// Получение закрытого ключа сертификата. Возвращаемый хэндл всегда должен освобождаться вызывающим (CryptReleaseContext)
BOOL AcquireCertificatePrivateKey(PCCERT_CONTEXT pCertContext, HCRYPTPROV *phCryptProv, DWORD *pdwKeySpec);

// RAII-обёртки над хэндлами CryptoAPI.
// Освобождение происходит в деструкторе, т.е. после HandleError(), поэтому GetLastError() не затирается.
#define DEFINE_HANDLE_GUARD(Name, Type, FreeExpr) \
  class Name { \
  public: \
    Type h; \
    Name() : h(0) {} \
    ~Name() { if (h) { FreeExpr; } } \
    Type Release() { Type tmp = h; h = 0; return tmp; } \
  private: \
    Name(const Name&); \
    Name& operator=(const Name&); \
  };

DEFINE_HANDLE_GUARD(ProvHandle, HCRYPTPROV, CryptReleaseContext(h, 0))
DEFINE_HANDLE_GUARD(HashHandle, HCRYPTHASH, CryptDestroyHash(h))
DEFINE_HANDLE_GUARD(KeyHandle, HCRYPTKEY, CryptDestroyKey(h))
DEFINE_HANDLE_GUARD(StoreHandle, HCERTSTORE, CertCloseStore(h, 0))
DEFINE_HANDLE_GUARD(CertContextHandle, PCCERT_CONTEXT, CertFreeCertificateContext(h))
DEFINE_HANDLE_GUARD(ChainHandle, PCCERT_CHAIN_CONTEXT, CertFreeCertificateChain(h))

#undef DEFINE_HANDLE_GUARD

#endif
