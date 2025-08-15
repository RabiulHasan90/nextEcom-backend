import jwt from 'jsonwebtoken';
import config from '../config';

const createToken = (user: { email: string, role: string }) => {
  const payload = {
    email: user.email,
    role: user.role,
  };

  return jwt.sign(payload, config.jwt_access_secret, {
    expiresIn: '1h',
  });
};
