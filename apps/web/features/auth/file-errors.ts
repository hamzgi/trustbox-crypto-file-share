/** User-facing errors must not expose signed URLs, keys or upstream responses. */
export function fileErrorMessage(error: unknown, operation?: "download" | "upload"): string {
  const code = error instanceof Error ? error.message : "";
  if (code === "RECIPIENT_FINGERPRINT_MISMATCH") return "수신자 ID 또는 암호화 키 지문이 일치하지 않습니다. 별도 경로로 다시 확인해 주세요.";
  if (code === "SIGNER_FINGERPRINT_MISMATCH") return "발신자 ID 또는 서명 키 지문이 일치하지 않습니다. 별도 경로로 다시 확인해 주세요.";
  if (code === "FILE_TOO_LARGE") return "이 버전에서는 64 MiB 이하 파일만 업로드하고 다운로드할 수 있습니다.";
  if (code === "UPLOAD_FINALIZE_UNCERTAIN") return "업로드 완료 여부를 확인하지 못했습니다. 다시 올리기 전에 파일 목록을 확인해 주세요.";
  if (code === "CHUNK_HASH_MISMATCH") return "파일 암호문의 무결성 검증에 실패해 다운로드를 중단했습니다.";
  if (code === "METADATA_HASH_MISMATCH") return "파일 정보의 무결성 검증에 실패해 다운로드를 중단했습니다.";
  if (code === "SIGNATURE_INVALID" || code === "INVALID_SIGNATURE") return "전자서명 검증에 실패해 작업을 중단했습니다.";
  if (operation === "download" && error instanceof Error && error.name === "OperationError")
    return "파일을 안전하게 복호화하지 못해 다운로드를 중단했습니다.";
  return "작업을 완료하지 못했습니다. 입력한 사용자 ID·지문과 서버 연결을 확인해 주세요.";
}
