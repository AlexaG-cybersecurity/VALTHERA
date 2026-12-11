
const writeAudit = require("../services/audit");

function authorize(...allowedRoles) {

    return (req, res, next) => {

        if (!req.user) {

            return res.status(401).json({
                success: false,
                message: "Authentication required."
            });

        }

        if (!allowedRoles.includes(req.user.role)) {

            try {

                writeAudit({
                    userId: req.user.id,
                    role: req.user.role,
                    module: "Access Control",
                    action:
                        "Access denied | " +
                        req.method + " " +
                        req.path
                });

            } catch (error) {

                console.error(
                    "[VALTHERA] Audit logging failed."
                );

            }

            return res.status(403).json({
                success: false,
                message: "Insufficient permissions."
            });

        }

        next();

    };

}

module.exports = authorize;
