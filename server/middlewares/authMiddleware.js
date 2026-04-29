import {clerkClient} from "@clerk/express"

export const protect = async (req, res, next) => {
    try {
        const {userId, has} = req.auth;

        if(!userId){
            return res.status(401).json({message: "Unauthorized"})
        }

        const hasPremiumPlan = has({permission: 'org:premium:access'}) || has({role: 'admin'}); // Placeholder for plan check
        // Note: Clerk 'has' helper in v2 usually takes an object with permission or role. 
        // If they use custom attributes, they might need a different approach.
        // However, the original code had 'has({plan: "premium"})'.
        
        req.plan = has({plan: 'premium'}) ? 'premium' : 'free';
        return next()
    } catch (error) {
        console.log(error);
        res.status(401).json({message: error.code || error.message});
    }
    
}

export const protectAdmin = async (req, res, next) => {
    try {
        const {userId} = req.auth;

        if(!userId){
            return res.status(401).json({message: "Unauthorized"})
        }

        const user = await clerkClient.users.getUser(userId);

        const isAdmin = process.env.ADMIN_EMAILS.split(",").includes(user.emailAddresses[0]?.emailAddress)

        if(!isAdmin){
            return res.status(401).json({message: "Unauthorized"})
        }
        return next()
    } catch (error) {
        console.log(error);
        res.status(401).json({message: error.code || error.message});
    }
    
}