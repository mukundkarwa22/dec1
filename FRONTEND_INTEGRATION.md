
# Frontend Integration Notes

This file contains tips to integrate the React frontend with the DecoFlow backend.

## Environment
Set in frontend `.env`:
REACT_APP_BACKEND_URL=http://localhost:8000

## Auth
- Backend uses access tokens (JWT) returned in JSON.
- Refresh tokens are set as httpOnly cookies on `/auth/login`.
- Implement axios interceptor to:
  - attach `Authorization: Bearer <token>` header
  - on 401, call `/auth/refresh` (POST) to rotate tokens, then retry original request.

## Example Axios setup (frontend/src/api.js)
```js
import axios from 'axios';
const API = axios.create({ baseURL: process.env.REACT_APP_BACKEND_URL || 'http://localhost:8000', withCredentials: true });
API.interceptors.request.use(cfg => {
  const t = localStorage.getItem('token');
  if (t) cfg.headers.Authorization = `Bearer ${t}`;
  return cfg;
});
API.interceptors.response.use(res => res, async err => {
  const orig = err.config;
  if (err.response && err.response.status === 401 && !orig._retry) {
    orig._retry = true;
    await API.post('/auth/refresh'); // refresh cookie-based token
    const newToken = localStorage.getItem('token');
    if (newToken) orig.headers.Authorization = `Bearer ${newToken}`;
    return API(orig);
  }
  return Promise.reject(err);
});
export default API;
```
