/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { describe, expect, it } from 'vitest'

import { customOAuthFormSchema } from '../custom-oauth/types'

const baseValidInput = {
  name: 'Yudao',
  slug: 'yudao',
  client_id: 'ai-api-sso',
  authorization_endpoint: 'https://idp.example/sso',
  token_endpoint: 'https://idp.example/admin-api/system/oauth2/token',
  user_info_endpoint: 'https://idp.example/admin-api/system/oauth2/user/get',
  user_id_field: 'data.id',
}

describe('customOAuthFormSchema tenant_id', () => {
  it('defaults tenant_id to an empty string when the field is omitted', () => {
    const parsed = customOAuthFormSchema.parse(baseValidInput)
    expect(parsed.tenant_id).toBe('')
  })

  it('keeps a provided tenant_id through parsing so it reaches the API payload', () => {
    const parsed = customOAuthFormSchema.parse({
      ...baseValidInput,
      tenant_id: '1',
    })
    expect(parsed.tenant_id).toBe('1')
  })
})
