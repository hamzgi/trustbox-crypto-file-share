# TrustBox 아키텍처

```text
Browser
  ├─ Web Crypto API: 키 생성, AES-GCM, RSA-OAEP, RSA-PSS, PBKDF2
  ├─ Web Worker: 8 MiB 청크 암복호화·해시
  ├─ FastAPI: 인증·권한·메타데이터·Presigned URL 요청
  └─ R2: 암호문 청크를 직접 PUT/GET

FastAPI
  ├─ Supabase JWT 검증
  ├─ PostgreSQL RLS 기반 파일·권한 메타데이터 처리
  └─ R2 S3 호환 Presigned URL 발급
```

백엔드는 파일 원문, FEK, 개인키 평문을 처리하지 않는다.
