/* H7000 stock-style probe: enable GPIO, settle, read status; preserve registers. */
#include <linux/module.h>
#include <linux/i2c.h>
#include <linux/gpio.h>
#include <linux/of_gpio.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/of.h>
#include <linux/workqueue.h>

struct ktz8864 {
	struct i2c_client *client;
	int en_gpio;
	struct delayed_work status_work;
};

static int ktz8864_read(struct ktz8864 *ktz, u8 reg)
{
	u8 value;
	struct i2c_client *client = ktz->client;
	struct i2c_msg msgs[] = {
		{ .addr = client->addr, .flags = client->flags & I2C_M_TEN,
		  .len = 1, .buf = &reg },
		{ .addr = client->addr,
		  .flags = (client->flags & I2C_M_TEN) | I2C_M_RD,
		  .len = 1, .buf = &value },
	};
	int ret = i2c_transfer(client->adapter, msgs, ARRAY_SIZE(msgs));

	return ret == ARRAY_SIZE(msgs) ? value : (ret < 0 ? ret : -EIO);
}

static void ktz8864_status_work(struct work_struct *work)
{
	struct ktz8864 *ktz = container_of(to_delayed_work(work),
					struct ktz8864, status_work);
	const u8 regs[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x12, 0x13 };
	int i;

	for (i = 0; i < ARRAY_SIZE(regs); i++)
		dev_info(&ktz->client->dev, "S5BL read reg=0x%02x value=%d\n",
			 regs[i], ktz8864_read(ktz, regs[i]));
}

static int ktz8864_probe(struct i2c_client *client,
			 const struct i2c_device_id *id)
{
	struct ktz8864 *ktz;
	int ret;

	ktz = devm_kzalloc(&client->dev, sizeof(*ktz), GFP_KERNEL);
	if (!ktz)
		return -ENOMEM;
	ktz->client = client;
	ktz->en_gpio = of_get_named_gpio(client->dev.of_node,
				       "ktz8864-en-gpio", 0);
	if (ktz->en_gpio == -EPROBE_DEFER)
		return -EPROBE_DEFER;
	if (!gpio_is_valid(ktz->en_gpio))
		return -EINVAL;
	ret = devm_gpio_request_one(&client->dev, ktz->en_gpio,
				   GPIOF_OUT_INIT_HIGH, "ktz8864-en");
	if (ret)
		return ret;
	msleep(10);
	i2c_set_clientdata(client, ktz);
	dev_info(&client->dev, "S5BL stock probe gpio=%d revision=%d; registers preserved\n",
		 ktz->en_gpio, ktz8864_read(ktz, 0x01));
	INIT_DELAYED_WORK(&ktz->status_work, ktz8864_status_work);
	schedule_delayed_work(&ktz->status_work, msecs_to_jiffies(20000));
	return 0;
}

static int ktz8864_remove(struct i2c_client *client)
{
	struct ktz8864 *ktz = i2c_get_clientdata(client);
	if (ktz)
		cancel_delayed_work_sync(&ktz->status_work);
	return 0;
}

static const struct of_device_id ktz8864_of_match[] = {
	{ .compatible = "ti,ktz8864" }, { }
};
MODULE_DEVICE_TABLE(of, ktz8864_of_match);
static const struct i2c_device_id ktz8864_id[] = {
	{ "ktz8864", 0 }, { }
};
MODULE_DEVICE_TABLE(i2c, ktz8864_id);
static struct i2c_driver ktz8864_driver = {
	.driver = { .name = "ktz8864", .of_match_table = ktz8864_of_match },
	.probe = ktz8864_probe,
	.remove = ktz8864_remove,
	.id_table = ktz8864_id,
};
module_i2c_driver(ktz8864_driver);
MODULE_DESCRIPTION("H7000 KTZ8864 stock probe and read-only diagnostics");
MODULE_LICENSE("GPL v2");
