import type { ApiRouteConfig, Handlers } from 'motia';

import { z } from 'zod';
import { v4 as uuidv4 } from 'uuid';
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken"
import {  prisma } from '../../lib/prisma';


const loginSchema = z.object({
  email: z.email("Invalid email"),
  password: z.string().min(8).regex(/^(?=.*?[A-Z])(?=.*?[a-z])(?=.*?[0-9])(?=.*?[#?!@$%^&*-]).{8,}$/,"password must contain uppecase,lowercase and a special character, it should be 8 character long")
})

const responseSchema = {
  200: z.object({
    message: z.string(),
    token: z.string()
  }),
  400: {
    message: z.string(),
    error: z.string()
  },
   500: {
    message: z.string(),
    error: z.string()
  }
}
export const config: ApiRouteConfig = {
  name: 'LoginAPI',
  type: 'api',
  path: '/user/login',
  method: 'POST',
  description: 'Receives hello request and emits event for processing',
  emits: [],
  bodySchema: loginSchema,
  responseSchema
};

export const handler: Handlers['LoginAPI'] = async (req, { logger }) => {
  const appName = process.env.APP_NAME || 'Motia App';
  const timestamp = new Date().toISOString();
  logger.info('user API endpoint called', { appName, timestamp });

try {
    

  const { success, data, error } = loginSchema.safeParse(req.body)

  if (!success) {
    logger.error("",error)
    return {
      status: 400,
      body: {
        message: "invalid email or password",
        error: "BAD_REQUEST"
      }

    }
  }
  const {email,password} = data;

  let user = await prisma.user.findUnique({
    where:{email}
  })

  if(!user){
    return {
      status:400,
      body:{
        message:"Invalid name or password",
        error:"USER_NOT_EXISTS"
      }
    }
  }
  
const compare = await bcrypt.compare(password,user.password)

if(!compare){
    return {
      status:400,
      body:{
        message:"Invalid name or password",
        error:"USER_NOT_EXISTS"
      }
    }
}

const token = jwt.sign({id:user.id},process.env.JWT_SECREAT!)
  return {
    status: 200,
    body: {
      message: 'Loggedin',
      token
    }
  };
  } catch (error) {
    return {
        status:500,
       body: {
    message:"Internal server error",
    error:"INTERNAL_SERVER_ERROR"
        }
    }
    
}
}

