import type { ApiRouteConfig, Handlers } from 'motia';

import { z } from 'zod';
import { v4 as uuidv4 } from 'uuid';
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken"
import {  prisma } from '../../lib/prisma';


const createUserSchema = z.object({
  name: z.string().min(3,"Name is too short"),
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
  name: 'SignupAPI',
  type: 'api',
  path: '/user/signup',
  method: 'POST',
  description: 'Receives hello request and emits event for processing',
  emits: [],
  bodySchema: createUserSchema,
  responseSchema
};

export const handler: Handlers['SignupAPI'] = async (req, { logger }) => {
  const appName = process.env.APP_NAME || 'Motia App';
  const timestamp = new Date().toISOString();
  logger.info('user API endpoint called', { appName, timestamp });


  const { success, data, error } = createUserSchema.safeParse(req.body)

  if (!success) {
    logger.error("",error)
    return {
      status: 400,
      body: {
        message: "invalid name, email or password",
        error: "BAD_REQUEST"
      }

    }
  }
  const {name,email,password} = data;

  let user = await prisma.user.findUnique({
    where:{email:data.email}
  })

  if(user){
    return {
      status:400,
      body:{
        message:"user already exists",
        error:"USER_EXISTS"
      }
    }
  }
  const apikey = uuidv4()
  const hashedPassword = await bcrypt.hash(password,10)

  user = await prisma.user.create({data:{name,email,password:hashedPassword,apikey}})

  if(!user){
     return {
      status:500,
      body:{
        message:"Unable to create user now",
        error:"INTERNEL_SERVER_ERROR"
      }
    }
  }

const token = jwt.sign({id:user.id},process.env.JWT_SECREAT!)
  return {
    status: 200,
    body: {
      message: 'user created',
      token
    }
  };
};
