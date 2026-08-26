import bcrypt from "bcryptjs";
import crypto from "crypto";
import jwt from "jsonwebtoken";
import User from "../models/User.js";
import transporter from "../config/email.js";

export const registerUser = async (req, res) => {
    try {
        const { name, email, password } = req.body;

        //check all field
        if (!name || !email || !password) {
            return res.status(400).json({
                message: "All field are required",
            });
        }

        //check existing user
        const existingUser = await User.findOne({ email });

        if (existingUser) {
            return res.status(400).json({
                message: "User already exists",
            });
        }

        //hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        const verificationToken = crypto.randomBytes(32).toString("hex");

        //create user
        const user = await User.create({
            name,
            email,
            password: hashedPassword,
            verificationToken,
        });

        const verificationLink = `http://localhost:5000/api/auth/verify-email/${verificationToken}`;

        await transporter.sendMail({
            from: process.env.EMAIL_USER,
            to: user.email,
            subject: "Verify your email",
            html:`
               <h2>Hello ${user.name}</h2>
               <p>Click the link below to verify your email:</p>
               <a href="${verificationLink}">Verify Email</a>
            `,
        });

        res.status(201).json({
            message: "User registered successfully",
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
            },
        });
    } catch (error) {
        res.status(500).json({
            message: error.message,
        });
    }
};

export const loginUser = async (req, res) => {
    try {
        const { email, password } = req.body;

        //check all field
        if (!email || !password) {
            return res.status(400).json({
                message: "Email and password aer required",
            });
        }

        //find user
        const user = await User.findOne({ email });

        if (!user) {
            return res.status(401).json({
                message: "Invalid email or password",
            });
        }

        //compare password
        const isPasswordCorrect = await bcrypt.compare(
            password,
            user.password
        );

        if (!isPasswordCorrect) {
            return res.status(401).json({
                message: "Invalid email or password"
            })
        }

        if (!user.isVerified) {
            return res.status(403).json({
                message: "Please verify your email first",
            });
        }

        const token = jwt.sign(
            { userId: user._id },
            process.env.JWT_SECRET,
            { expiresIn: "7d"}
        );

        res.status(200).json({
            message: "Login successful",
            token,
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
            },
        });
    } catch (error) {
        res.status(500).json({
            message: error.message,
        });
    }
};

export const verifyEmail = async (req, res) => {
    try {
        const { token } = req.params;

        //find user using verification token
        const user = await User.findOne({
            verificationToken: token,
        });

        if (!user) {
            return res.status(400).json({
                message: "Invalid or expired verification link",
            });
        }

        //verify user
        user.isVerified = true;
        user.verificationToken = undefined;

        await user.save();

        res.status(200).json({
            message: "Email verified successfully",
        });
    } catch (error) {
        res.status(500).json({
            message: error.message,
        });
    }
};