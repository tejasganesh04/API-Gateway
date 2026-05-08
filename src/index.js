const express = require('express');
const { PORT } = require('./config/server-config');
const { sequelize } = require('./models');
const apiRoutes = require('./routes');

const app = express();

// Body parsing only applied to /api/v1/auth — routes the Gateway handles directly.
// Proxy routes (/flights, /bookings etc.) must NOT have body parsed here,
// as consuming the stream prevents http-proxy-middleware from forwarding the body.
app.use('/api/v1/auth', express.json());
app.use('/api/v1/auth', express.urlencoded({ extended: true }));

app.use('/api', apiRoutes);

app.listen(PORT, async () => {
    console.log(`API Gateway running on port ${PORT}`);
    try {
        await sequelize.authenticate();
        console.log('DB connected');
    } catch (err) {
        console.error('DB connection failed:', err.message);
    }
});
