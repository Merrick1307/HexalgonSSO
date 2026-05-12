from app.domain.ports.token_signer import TokenSignerPort


class UserInfoService:
    def __init__(self, *, token_signer: TokenSignerPort) -> None:
        self.token_signer = token_signer

    async def build_userinfo(self, token: str) -> dict:
        payload = await self.token_signer.verify_token(token)
        return {
            'sub': payload['sub'],
            'email': payload.get('email'),
            'email_verified': payload.get('email_verified'),
            'name': payload.get('name'),
            'given_name': payload.get('given_name'),
            'family_name': payload.get('family_name'),
        }
