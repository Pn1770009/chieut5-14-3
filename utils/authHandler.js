let jwt = require("jsonwebtoken");
let fs = require("fs");
let path = require("path");
let userController = require("../controllers/users");

let publicKey;
try {
  publicKey = fs.readFileSync(path.join(__dirname, "..", "public.pem"), "utf8");
} catch (error) {
  console.error("Failed to read public key for JWT RS256:", error.message);
}

module.exports = {
  checkLogin: async function (req, res, next) {
    if (!publicKey) {
      return res.status(500).send("server jwt config not found");
    }
    try {

      let authHeader = req.headers.authorization;

      // kiểm tra header
      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).send("ban chua dang nhap");
      }

      // lấy token
      let token = authHeader.split(" ")[1];

      // verify token
      let result = jwt.verify(token, publicKey, { algorithms: ["RS256"] });

      // kiểm tra hạn token
      if (result.exp * 1000 < Date.now()) {
        return res.status(403).send("token het han");
      }

      // tìm user
      let user = await userController.FindUserById(result.id);

      if (!user) {
        return res.status(401).send("nguoi dung khong ton tai");
      }

      // lưu user vào request
      req.user = user;

      next();

    } catch (error) {
      return res.status(401).send("token khong hop le");
    }
  }
};